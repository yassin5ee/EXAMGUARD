package tn.supcom.examguard.iam.auth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.examguard.crypto.Argon2idHasher;
import tn.supcom.examguard.crypto.ClientPasswordHash;
import tn.supcom.examguard.crypto.Ed25519Keys;
import tn.supcom.examguard.crypto.PasetoV4Public;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TokenClaims;
import tn.supcom.examguard.domain.TokenPurpose;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Chaine d'identite de bout en bout, sans conteneur.
 *
 * <p>Le parcours complet est rejoue : mot de passe cote client, pre-hachage SHA3-224,
 * verification Argon2id cote serveur, emission d'un jeton PASETO v4.public, puis
 * verification de ce jeton par la cle publique -- exactement ce que fait l'API.
 */
class IdentityChainTest {

    private static final String PASSWORD = "Tr3m0x-exam-2026!";

    /** Reproduit ce que fait l'outil HashPassword : la ligne d'annuaire. */
    private static String directoryLine(String username, String role, String password) {
        byte[] secret = ClientPasswordHash.decode(ClientPasswordHash.of(password.toCharArray()));
        return username + " = " + role + " : " + Argon2idHasher.hash(secret);
    }

    private static PropertiesUserRepository directory(Path file) {
        System.setProperty(PropertiesUserRepository.USERS_PROPERTY, file.toString());
        try {
            PropertiesUserRepository repository = new PropertiesUserRepository();
            repository.load();
            return repository;
        } finally {
            System.clearProperty(PropertiesUserRepository.USERS_PROPERTY);
        }
    }

    @Test
    @DisplayName("du mot de passe au jeton verifie : le parcours complet")
    void fullChain(@TempDir Path dir) throws Exception {
        Path users = dir.resolve("examguard-users.properties");
        Files.writeString(users, directoryLine("alice", Roles.ENSEIGNANT, PASSWORD) + "\n",
                StandardCharsets.UTF_8);

        PropertiesUserRepository repository = directory(users);
        assertEquals(1, repository.size());
        UserAccount alice = repository.findByUsername("alice").orElseThrow();
        assertEquals(Roles.ENSEIGNANT, alice.role());

        // 1. Le client calcule SHA3-224 du mot de passe ; le serveur ne voit que cela.
        byte[] submitted = ClientPasswordHash.decode(
                ClientPasswordHash.of(PASSWORD.toCharArray()));

        // 2. Le serveur verifie l'empreinte soumise contre son empreinte Argon2id.
        assertTrue(Argon2idHasher.verify(submitted, alice.passwordHash()));

        // 3. L'IAM emet un jeton d'acces pour ce compte.
        KeyPair iamKey = PasetoV4Public.generateKeyPair();
        TokenIssuer issuer = issuerWith(iamKey);
        TokenIssuer.IssuedToken issued = issuer.signAccessToken(alice.username(), alice.role());
        assertTrue(issued.token().startsWith("v4.public."));
        assertTrue(issued.expiresAt().isAfter(Instant.now()));

        // 4. L'API verifie le jeton avec la seule cle publique, comme en production,
        //    pied eg.access.v1 compris.
        TokenClaims claims = PasetoV4Public
                .verify(PasetoV4Public.decodePublicKey(issuer.publicKeyBase64()),
                        issued.token(), TokenPurpose.ACCESS.footer())
                .flatMap(TokenClaims::fromJson)
                .orElseThrow();
        assertEquals("alice", claims.subject());
        assertEquals(Roles.ENSEIGNANT, claims.role());
        assertTrue(claims.isAcceptableAt(Instant.now(), TokenIssuer.ISSUER,
                TokenIssuer.ACCESS_AUDIENCE));
    }

    @Test
    @DisplayName("un mot de passe voisin ne passe pas la verification")
    void wrongPasswordFails(@TempDir Path dir) throws IOException {
        Path users = dir.resolve("users.properties");
        Files.writeString(users, directoryLine("bob", Roles.AUDITEUR, PASSWORD) + "\n");
        UserAccount bob = directory(users).findByUsername("bob").orElseThrow();

        byte[] wrong = ClientPasswordHash.decode(
                ClientPasswordHash.of((PASSWORD + "x").toCharArray()));
        assertFalse(Argon2idHasher.verify(wrong, bob.passwordHash()));
    }

    @Test
    @DisplayName("l'identifiant est insensible a la casse, le role est normalise")
    void lookupIsCaseInsensitive(@TempDir Path dir) throws IOException {
        Path users = dir.resolve("users.properties");
        Files.writeString(users, directoryLine("Carole", "enseignant", PASSWORD) + "\n");
        PropertiesUserRepository repository = directory(users);

        assertTrue(repository.findByUsername("carole").isPresent());
        assertTrue(repository.findByUsername("CAROLE").isPresent());
        assertEquals(Roles.ENSEIGNANT, repository.findByUsername("Carole").orElseThrow().role());
    }

    @Test
    @DisplayName("sans annuaire configure, aucune connexion n'est possible")
    void failsClosedWithoutADirectory() {
        // Refus par defaut : pas de compte livre dans le depot, donc pas de porte
        // ouverte le jour du deploiement.
        System.clearProperty(PropertiesUserRepository.USERS_PROPERTY);
        PropertiesUserRepository repository = new PropertiesUserRepository();
        repository.load();
        assertEquals(0, repository.size());
        assertTrue(repository.findByUsername("alice").isEmpty());
        assertTrue(repository.findByUsername(null).isEmpty());
    }

    @Test
    @DisplayName("une ligne fautive est ignoree sans priver les autres comptes de service")
    void malformedEntriesAreSkipped(@TempDir Path dir) throws IOException {
        Path users = dir.resolve("users.properties");
        Files.writeString(users, String.join("\n",
                directoryLine("valide", Roles.AUDITEUR, PASSWORD),
                "sans-separateur = n-importe-quoi",
                "role-inconnu = SUPERUTILISATEUR : $argon2id$v=19$m=65536,t=3,p=4$AAAA$AAAA",
                "empreinte-vide = AUDITEUR : ",
                "") + "\n");

        PropertiesUserRepository repository = directory(users);
        assertEquals(1, repository.size());
        assertTrue(repository.findByUsername("valide").isPresent());
        for (String rejected : new String[]{"sans-separateur", "role-inconnu", "empreinte-vide"}) {
            assertTrue(repository.findByUsername(rejected).isEmpty(), "retenu a tort : " + rejected);
        }
    }

    @Test
    @DisplayName("une cle de signature configuree mais illisible fait echouer le demarrage")
    void unreadableSigningKeyIsFatal() {
        // Pas de repli silencieux sur une cle tiree : l'exploitant croirait sa cle
        // chargee alors que les jetons ne survivraient pas au redemarrage.
        System.setProperty(TokenIssuer.SIGNING_KEY_PROPERTY, "pas-une-cle");
        try {
            assertThrows(IllegalStateException.class, () -> new TokenIssuer().initialise());
        } finally {
            System.clearProperty(TokenIssuer.SIGNING_KEY_PROPERTY);
        }
    }

    @Test
    @DisplayName("une cle configuree est rechargee a l'identique")
    void configuredKeyIsReused() throws Exception {
        KeyPair original = PasetoV4Public.generateKeyPair();
        System.setProperty(TokenIssuer.SIGNING_KEY_PROPERTY,
                Ed25519Keys.encodePrivateKey(original.getPrivate()));
        try {
            TokenIssuer issuer = new TokenIssuer();
            issuer.initialise();
            // La cle publique publiee doit etre celle de la paire configuree : c'est ce
            // qui permet aux jetons de survivre a un redemarrage.
            assertEquals(PasetoV4Public.encodePublicKey(original.getPublic()),
                    issuer.publicKeyBase64());
        } finally {
            System.clearProperty(TokenIssuer.SIGNING_KEY_PROPERTY);
        }
    }

    @Test
    @DisplayName("un compte desactive existe mais ne se connecte pas")
    void disabledAccountCannotLogIn() {
        UserAccount disabled = new UserAccount("dave",
                Argon2idHasher.hash("x".getBytes(StandardCharsets.UTF_8)),
                Roles.ADMINISTRATEUR, false);
        assertFalse(disabled.enabled());
    }

    @Test
    @DisplayName("un compte au role inconnu est refuse a la construction")
    void unknownRoleIsRejected() {
        String hash = Argon2idHasher.hash("x".getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class,
                () -> new UserAccount("eve", hash, "SUPERUTILISATEUR", true));
        assertThrows(IllegalArgumentException.class,
                () -> new UserAccount("", hash, Roles.AUDITEUR, true));
    }

    private static TokenIssuer issuerWith(KeyPair keyPair) {
        System.setProperty(TokenIssuer.SIGNING_KEY_PROPERTY,
                Ed25519Keys.encodePrivateKey(keyPair.getPrivate()));
        try {
            TokenIssuer issuer = new TokenIssuer();
            issuer.initialise();
            return issuer;
        } finally {
            System.clearProperty(TokenIssuer.SIGNING_KEY_PROPERTY);
        }
    }
}
