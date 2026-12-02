package tn.supcom.examguard.iam.oauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.supcom.examguard.crypto.PasetoV4Public;
import tn.supcom.examguard.crypto.Pkce;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.domain.TokenClaims;
import tn.supcom.examguard.domain.TokenPurpose;
import tn.supcom.examguard.iam.auth.TokenIssuer;

import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;

import static java.nio.charset.StandardCharsets.UTF_8;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * L'octroi par code d'autorisation, controle par controle.
 *
 * <p>Ces tests exercent la logique de decision directement, sans conteneur : le code
 * est signe et verifie par un vrai {@link TokenIssuer}, avec une vraie cle Ed25519, et
 * chacun des sept controles est mis en echec a tour de role.
 */
class AuthorizationCodeGrantTest {

    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final TenantId SUPCOM = TenantId.of("supcom");
    private static final TenantId ENIT = TenantId.of("enit");
    private static final String CLIENT = "frontoffice";
    private static final String REDIRECT = "https://examguard.tr3m0x.me/callback";

    private KeyPair keyPair;
    private TokenIssuer issuer;

    @BeforeEach
    void setUp() throws Exception {
        keyPair = PasetoV4Public.generateKeyPair();
        issuer = new TokenIssuer(keyPair, Duration.ofMinutes(15));
    }

    private AuthorizationCode freshCode() {
        return AuthorizationCode.issue(SUPCOM, "mohamed.salah", Roles.ENSEIGNANT, CLIENT,
                REDIRECT, Pkce.challengeFor(VERIFIER), Instant.now());
    }

    // ------------------------------------------------------- le parcours nominal

    @Test
    @DisplayName("le parcours complet : autorisation, echange PKCE, jeton d'acces")
    void happyPath() throws Exception {
        AuthorizationCode code = freshCode();
        String signed = issuer.signAuthorizationCode(code);

        // Le code est un PASETO, pas un identifiant opaque pointant une ligne de table.
        assertTrue(signed.startsWith("v4.public."));

        AuthorizationCode redeemed = issuer.verifyAuthorizationCode(SUPCOM, signed).orElseThrow();

        // Tout ce dont l'echange a besoin voyage dans le code lui-meme.
        assertEquals("mohamed.salah", redeemed.subject());
        assertEquals(Roles.ENSEIGNANT, redeemed.role());
        assertEquals(CLIENT, redeemed.clientId());
        assertEquals(REDIRECT, redeemed.redirectUri());
        assertEquals(code.codeId(), redeemed.codeId());
        assertTrue(redeemed.isLiveAt(Instant.now()));
        assertTrue(Pkce.verify(VERIFIER, redeemed.codeChallenge()));

        // Et le jeton d'acces delivre est bien un jeton d'acces.
        TokenIssuer.IssuedToken access =
                issuer.signAccessToken(SUPCOM, redeemed.subject(), redeemed.role());
        TokenClaims claims = PasetoV4Public
                .verify(issuer.verificationKey(), access.token(), TokenPurpose.ACCESS.footer(SUPCOM))
                .flatMap(TokenClaims::fromJson)
                .orElseThrow();
        assertEquals("mohamed.salah", claims.subject());
        assertEquals(Roles.ENSEIGNANT, claims.role());
        assertEquals(TokenIssuer.ACCESS_AUDIENCE, claims.audience());
    }

    @Test
    @DisplayName("aucun etat n'est ecrit a l'autorisation : un autre emetteur honore le code")
    void grantIsStateless() throws Exception {
        // La propriete qui justifie la conception. Le code est verifie par une instance
        // de TokenIssuer qui n'a jamais vu l'autorisation -- elle partage seulement la
        // cle. C'est ce qu'un redemarrage, ou une seconde machine, produirait.
        String signed = issuer.signAuthorizationCode(freshCode());

        // Seule la cle est commune. Aucune table, aucun cache, aucune session.
        TokenIssuer elsewhere = new TokenIssuer(keyPair, Duration.ofMinutes(15));

        assertTrue(elsewhere.verifyAuthorizationCode(SUPCOM, signed).isPresent(),
                "le code doit rester valide sans aucun etat partage");
    }

    // ------------------------------------------- les controles, mis en echec

    @Test
    @DisplayName("controle 1 : un jeton d'acces presente comme code est refuse")
    void refusesAnAccessTokenAsACode() throws Exception {
        String access = issuer.signAccessToken(SUPCOM, "mohamed.salah", Roles.ENSEIGNANT).token();

        assertTrue(issuer.verifyAuthorizationCode(SUPCOM, access).isEmpty(),
                "le pied eg.access.v1 ne doit pas passer pour un code");
    }

    @Test
    @DisplayName("controle 2 : un code signe par une autre cle est refuse")
    void refusesAForeignSignature() throws Exception {
        KeyPair impostor = PasetoV4Public.generateKeyPair();
        String forged = PasetoV4Public.sign(impostor.getPrivate(), freshCode().toJson(),
                TokenPurpose.AUTHORIZATION_CODE.footer(SUPCOM));

        assertTrue(issuer.verifyAuthorizationCode(SUPCOM, forged).isEmpty());
    }

    @Test
    @DisplayName("controle 2 : alterer un seul bit du code l'invalide")
    void refusesATamperedCode() throws Exception {
        String signed = issuer.signAuthorizationCode(freshCode());
        String withoutHeader = signed.substring(PasetoV4Public.HEADER.length());
        int separator = withoutHeader.indexOf('.');
        String footer = withoutHeader.substring(separator);
        byte[] body = java.util.Base64.getUrlDecoder()
                .decode(withoutHeader.substring(0, separator));

        for (int i = 0; i < body.length; i += 5) {
            byte[] altered = body.clone();
            altered[i] ^= 0x01;
            String forged = PasetoV4Public.HEADER
                    + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(altered)
                    + footer;
            assertTrue(issuer.verifyAuthorizationCode(SUPCOM, forged).isEmpty(),
                    "octet altere accepte : " + i);
        }
    }

    @Test
    @DisplayName("controle 3 : un code expire est refuse")
    void refusesAnExpiredCode() {
        Instant past = Instant.now().minus(Duration.ofMinutes(5));
        AuthorizationCode stale = AuthorizationCode.issue(SUPCOM, "mohamed.salah", Roles.ENSEIGNANT,
                CLIENT, REDIRECT, Pkce.challengeFor(VERIFIER), past);

        assertFalse(stale.isLiveAt(Instant.now()));
        // Et le code vit bien soixante secondes, pas davantage.
        assertEquals(60, Duration.between(stale.issuedAt(), stale.expiresAt()).toSeconds());
    }

    @Test
    @DisplayName("controle 4 : un code delivre a un autre client n'est pas echangeable")
    void codeIsBoundToItsClient() throws Exception {
        String signed = issuer.signAuthorizationCode(freshCode());
        AuthorizationCode redeemed = issuer.verifyAuthorizationCode(SUPCOM, signed).orElseThrow();

        // Ce que l'endpoint compare : le client_id presente contre celui du code.
        assertNotEquals("admin", redeemed.clientId());
        assertEquals(CLIENT, redeemed.clientId());
    }

    @Test
    @DisplayName("controle 5 : la redirect_uri de l'echange doit etre celle de l'autorisation")
    void codeIsBoundToItsRedirectUri() throws Exception {
        String signed = issuer.signAuthorizationCode(freshCode());
        AuthorizationCode redeemed = issuer.verifyAuthorizationCode(SUPCOM, signed).orElseThrow();

        assertNotEquals("https://attaquant.test/callback", redeemed.redirectUri());
        assertEquals(REDIRECT, redeemed.redirectUri());
    }

    @Test
    @DisplayName("controle 6 : sans le verifieur, un code intercepte ne vaut rien")
    void codeIsUselessWithoutTheVerifier() throws Exception {
        // Le scenario que PKCE adresse : l'attaquant a le code en entier -- il l'a lu
        // dans un journal, dans l'historique, ou dans un en-tete Referer -- mais le
        // verifieur n'a jamais quitte le client.
        String signed = issuer.signAuthorizationCode(freshCode());
        AuthorizationCode stolen = issuer.verifyAuthorizationCode(SUPCOM, signed).orElseThrow();

        assertFalse(Pkce.verify("un-verifieur-invente-de-quarante-trois-caracteres",
                stolen.codeChallenge()));
        assertFalse(Pkce.verify(Pkce.challengeFor(VERIFIER), stolen.codeChallenge()),
                "rejouer le defi a la place du verifieur ne doit pas marcher");
        // Seul le vrai verifieur passe.
        assertTrue(Pkce.verify(VERIFIER, stolen.codeChallenge()));
    }

    @Test
    @DisplayName("controle 7 : un code ne s'echange qu'une fois")
    void codeIsSingleUse() {
        ReplayGuard guard = new ReplayGuard();
        AuthorizationCode code = freshCode();

        assertTrue(guard.consume(code.codeId(), code.expiresAt()), "premier echange");
        assertFalse(guard.consume(code.codeId(), code.expiresAt()), "rejeu refuse");
        assertFalse(guard.consume(code.codeId(), code.expiresAt()), "et toujours refuse");
    }

    // --------------------------------------------------- integrite de la charge

    @Test
    @DisplayName("la charge utile du code fait un aller-retour fidele")
    void payloadRoundTrips() {
        AuthorizationCode code = freshCode();
        AuthorizationCode read = AuthorizationCode.fromJson(SUPCOM, code.toJson()).orElseThrow();

        assertEquals(code, read, "le record doit se relire a l'identique");
    }

    @Test
    @DisplayName("une charge utile illisible ou incoherente est refusee sans exception")
    void refusesMalformedPayload() {
        assertTrue(AuthorizationCode.fromJson(SUPCOM, null).isEmpty(), "null");
        assertTrue(AuthorizationCode.fromJson(SUPCOM, new byte[0]).isEmpty(), "vide");
        assertTrue(AuthorizationCode.fromJson(SUPCOM, "pas du json".getBytes(UTF_8)).isEmpty());
        assertTrue(AuthorizationCode.fromJson(SUPCOM, "{}".getBytes(UTF_8)).isEmpty(),
                "objet sans aucune revendication");

        // Un role inconnu doit faire echouer la relecture : c'est la seule chose qui
        // empeche un role invente d'arriver jusqu'au jeton d'acces.
        String unknownRole = """
                {"sub":"a","role":"ROLE_FANTOME","cid":"c","uri":"u","cha":"x","jti":"j",
                 "iat":"2026-01-01T00:00:00Z","exp":"2026-01-01T00:01:00Z"}""";
        assertTrue(AuthorizationCode.fromJson(SUPCOM, unknownRole.getBytes(UTF_8)).isEmpty(),
                "role inconnu accepte");

        // Expiration anterieure a l'emission : incoherent, donc refuse.
        String backwards = """
                {"sub":"a","role":"ENSEIGNANT","cid":"c","uri":"u","cha":"x","jti":"j",
                 "iat":"2026-01-01T00:01:00Z","exp":"2026-01-01T00:00:00Z"}""";
        assertTrue(AuthorizationCode.fromJson(SUPCOM, backwards.getBytes(UTF_8)).isEmpty(),
                "expiration anterieure a l'emission acceptee");
    }

    @Test
    @DisplayName("un code incomplet ou a role inconnu ne peut pas etre construit")
    void refusesToBuildAnInvalidCode() {
        Instant now = Instant.now();
        String challenge = Pkce.challengeFor(VERIFIER);

        assertThrows(IllegalArgumentException.class, () -> AuthorizationCode.issue(SUPCOM, "", Roles.ENSEIGNANT, CLIENT, REDIRECT, challenge, now), "sujet vide");
        assertThrows(IllegalArgumentException.class, () -> AuthorizationCode.issue(SUPCOM, "a", "ROLE_FANTOME", CLIENT, REDIRECT, challenge, now), "role inconnu");
        assertThrows(IllegalArgumentException.class, () -> AuthorizationCode.issue(SUPCOM, "a", Roles.ENSEIGNANT, "", REDIRECT, challenge, now), "client vide");
        assertThrows(IllegalArgumentException.class, () -> AuthorizationCode.issue(SUPCOM, "a", Roles.ENSEIGNANT, CLIENT, REDIRECT, "", now), "defi vide");
    }

    @Test
    @DisplayName("chaque code recoit un identifiant distinct")
    void eachCodeHasItsOwnIdentifier() {
        // Sans cela, l'unicite d'usage s'appliquerait au mauvais code : deux
        // autorisations simultanees pour le meme compte partageraient un jti, et la
        // premiere consommation brulerait la seconde.
        AuthorizationCode first = freshCode();
        AuthorizationCode second = freshCode();

        assertNotEquals(first.codeId(), second.codeId());
    }

    // ------------------------------------------- cloisonnement entre etablissements

    @Test
    @DisplayName("un code d'un etablissement n'est pas echangeable par un autre")
    void codeIsBoundToItsTenant() throws Exception {
        // Le scenario : un client de enit presente un code delivre a supcom. Le
        // locataire attendu vient de l'enregistrement du client, donc le pied attendu
        // est eg.code.v1:enit -- et la verification echoue avant toute lecture.
        String supcomCode = issuer.signAuthorizationCode(freshCode());

        assertTrue(issuer.verifyAuthorizationCode(SUPCOM, supcomCode).isPresent(),
                "le code doit etre valide chez lui");
        assertTrue(issuer.verifyAuthorizationCode(ENIT, supcomCode).isEmpty(),
                "FUITE ENTRE ETABLISSEMENTS : enit echange un code de supcom");
    }

    @Test
    @DisplayName("un jeton de rafraichissement ne traverse pas la frontiere")
    void refreshTokenIsBoundToItsTenant() throws Exception {
        TokenIssuer.IssuedToken refresh =
                issuer.signRefreshToken(SUPCOM, "mohamed.salah", Roles.ENSEIGNANT);

        assertTrue(issuer.verifyRefreshToken(SUPCOM, refresh.token()).isPresent());
        assertTrue(issuer.verifyRefreshToken(ENIT, refresh.token()).isEmpty(),
                "FUITE : un rafraichissement de supcom vaut chez enit");
    }

    @Test
    @DisplayName("un meme identifiant dans deux etablissements donne deux jetons sans rapport")
    void sameUsernameInTwoTenantsIsTwoIdentities() throws Exception {
        // alice@supcom et alice@enit sont deux personnes. Leurs jetons ne doivent pas
        // etre interchangeables, meme a sujet et role identiques.
        TokenIssuer.IssuedToken atSupcom =
                issuer.signAccessToken(SUPCOM, "alice", Roles.RESPONSABLE_EXAMEN);
        TokenIssuer.IssuedToken atEnit =
                issuer.signAccessToken(ENIT, "alice", Roles.RESPONSABLE_EXAMEN);

        assertNotEquals(atSupcom.token(), atEnit.token());

        // Chacun ne verifie que sous son propre etablissement.
        assertTrue(PasetoV4Public.verify(issuer.verificationKey(), atSupcom.token(),
                TokenPurpose.ACCESS.footer(SUPCOM)).isPresent());
        assertTrue(PasetoV4Public.verify(issuer.verificationKey(), atSupcom.token(),
                TokenPurpose.ACCESS.footer(ENIT)).isEmpty(),
                "FUITE : le jeton d'alice@supcom vaut pour alice@enit");
    }

    @Test
    @DisplayName("sans locataire, aucune verification n'aboutit")
    void verificationFailsClosedWithoutATenant() throws Exception {
        String code = issuer.signAuthorizationCode(freshCode());
        TokenIssuer.IssuedToken refresh =
                issuer.signRefreshToken(SUPCOM, "mohamed.salah", Roles.ENSEIGNANT);

        assertTrue(issuer.verifyAuthorizationCode(null, code).isEmpty());
        assertTrue(issuer.verifyRefreshToken(null, refresh.token()).isEmpty());
        assertTrue(AuthorizationCode.fromJson(null, freshCode().toJson()).isEmpty());
    }
}
