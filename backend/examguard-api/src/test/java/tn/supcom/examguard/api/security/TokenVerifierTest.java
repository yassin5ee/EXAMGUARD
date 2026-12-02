package tn.supcom.examguard.api.security;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.supcom.examguard.crypto.PasetoV4Public;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TokenClaims;
import tn.supcom.examguard.domain.TokenPurpose;

import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Chaine complete : l'IAM signe, l'API verifie. */
class TokenVerifierTest {

    private static final String ISS = "examguard-iam";
    private static final String AUD = "examguard-api";

    private static KeyPair iam;
    private static KeyPair impostor;
    private static TokenVerifier verifier;

    @BeforeAll
    static void keys() throws Exception {
        iam = PasetoV4Public.generateKeyPair();
        impostor = PasetoV4Public.generateKeyPair();
        verifier = new TokenVerifier(iam.getPublic());
    }

    /** Un jeton d'acces en regle : pied {@code eg.access.v1}. */
    private static String token(KeyPair signer, TokenClaims claims) throws Exception {
        return PasetoV4Public.sign(signer.getPrivate(), claims.toJson(),
                TokenPurpose.ACCESS.footer());
    }

    private static TokenClaims valid(String role) {
        return TokenClaims.issue(ISS, AUD, "alice", role, Instant.now(), Duration.ofMinutes(15));
    }

    @Test
    @DisplayName("un jeton emis par l'IAM est accepte avec son role")
    void acceptsAGenuineToken() throws Exception {
        TokenClaims issued = valid(Roles.RESPONSABLE_EXAMEN);
        TokenClaims verified = verifier.verify(token(iam, issued)).orElseThrow();
        assertEquals("alice", verified.subject());
        assertEquals(Roles.RESPONSABLE_EXAMEN, verified.role());
        assertEquals(issued.tokenId(), verified.tokenId());
    }

    @Test
    @DisplayName("un jeton signe par une autre cle est refuse")
    void rejectsAForeignSigner() throws Exception {
        // Le coeur de la garantie : seule la cle de l'IAM ouvre l'API.
        assertTrue(verifier.verify(token(impostor, valid(Roles.AUDITEUR))).isEmpty());
    }

    @Test
    @DisplayName("un jeton expire est refuse, meme signe correctement")
    void rejectsAnExpiredToken() throws Exception {
        Instant longAgo = Instant.now().minus(Duration.ofHours(2));
        TokenClaims stale = TokenClaims.issue(ISS, AUD, "alice", Roles.AUDITEUR,
                longAgo, Duration.ofMinutes(15));
        assertTrue(verifier.verify(token(iam, stale)).isEmpty());
    }

    @Test
    @DisplayName("un jeton emis pour un autre destinataire est refuse")
    void rejectsAnotherAudience() throws Exception {
        TokenClaims elsewhere = TokenClaims.issue(ISS, "examguard-admin", "alice",
                Roles.ENSEIGNANT, Instant.now(), Duration.ofMinutes(15));
        assertTrue(verifier.verify(token(iam, elsewhere)).isEmpty());
    }

    @Test
    @DisplayName("un jeton d'un autre emetteur est refuse")
    void rejectsAnotherIssuer() throws Exception {
        TokenClaims foreign = TokenClaims.issue("un-autre-iam", AUD, "alice",
                Roles.ENSEIGNANT, Instant.now(), Duration.ofMinutes(15));
        assertTrue(verifier.verify(token(iam, foreign)).isEmpty());
    }

    @Test
    @DisplayName("alterer la charge utile invalide le jeton")
    void rejectsATamperedPayload() throws Exception {
        // Tentative d'elevation de privilege : reecrire le role dans la charge utile.
        //
        // Le jeton a desormais quatre segments, v4.public.<corps>.<pied> : le corps seul
        // est altere, et le pied est rattache intact, pour que l'echec provienne bien de
        // la signature et non du controle d'objectif.
        String genuine = token(iam, valid(Roles.RESPONSABLE_EXAMEN));
        String withoutHeader = genuine.substring(PasetoV4Public.HEADER.length());
        int footerSeparator = withoutHeader.indexOf('.');
        String footer = withoutHeader.substring(footerSeparator);
        byte[] decoded = java.util.Base64.getUrlDecoder()
                .decode(withoutHeader.substring(0, footerSeparator));

        for (int i = 0; i < decoded.length; i += 7) {
            byte[] altered = decoded.clone();
            altered[i] ^= 0x01;
            String forged = PasetoV4Public.HEADER
                    + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(altered)
                    + footer;
            assertTrue(verifier.verify(forged).isEmpty(), "octet altere accepte : " + i);
        }
    }

    @Test
    @DisplayName("sans cle configuree, le verificateur refuse tout")
    void failsClosedWithoutAKey() throws Exception {
        // Fermeture par defaut : un defaut de configuration se traduit par un refus de
        // service, jamais par une acceptation.
        TokenVerifier blind = new TokenVerifier(null);
        assertFalse(blind.isOperational());
        assertTrue(blind.verify(token(iam, valid(Roles.AUDITEUR))).isEmpty());
    }

    @Test
    @DisplayName("entrees degenerees : refus sans exception")
    void rejectsMalformedInput() {
        for (String candidate : new String[]{null, "", "Bearer", "v4.public.", "v4.local.AAAA",
                "eyJhbGciOiJub25lIn0.eyJyb2xlIjoiQVVESVRFVVIifQ."}) {
            assertTrue(verifier.verify(candidate).isEmpty(), "accepte a tort : " + candidate);
        }
    }

    @Test
    @DisplayName("le contexte de securite expose l'identite du jeton, sans hierarchie de roles")
    void securityContextExposesExactlyOneRole() throws Exception {
        TokenClaims claims = verifier.verify(token(iam, valid(Roles.AUDITEUR))).orElseThrow();
        TokenSecurityContext context = new TokenSecurityContext(claims, true);

        assertEquals("alice", context.getUserPrincipal().getName());
        assertEquals("Bearer", context.getAuthenticationScheme());
        assertTrue(context.isSecure());
        assertTrue(context.isUserInRole(Roles.AUDITEUR));
        for (String other : Roles.all()) {
            if (!other.equals(Roles.AUDITEUR)) {
                assertFalse(context.isUserInRole(other), "role implique a tort : " + other);
            }
        }
        // Ni prefixe, ni joker, ni insensibilite a la casse.
        assertFalse(context.isUserInRole("AUDITEUR "));
        assertFalse(context.isUserInRole("auditeur"));
        assertFalse(context.isUserInRole("*"));
        assertFalse(context.isUserInRole(null));
    }

    // ------------------------------------------------- confusion entre objectifs

    @Test
    @DisplayName("un code d'autorisation presente comme jeton d'acces est refuse")
    void refusesAnAuthorizationCodePresentedAsAnAccessToken() throws Exception {
        // La meme cle signe les trois sortes de jetons : seul le pied les distingue.
        // Sans ce controle, un code d'autorisation -- qui porte deja un sujet et un role
        // valides -- servirait directement de jeton d'acces, et l'echange PKCE serait
        // contourne. C'est l'attaque que ce test documente.
        TokenClaims claims = TokenClaims.issue("examguard-iam", "examguard-api",
                "mohamed.salah", Roles.ENSEIGNANT, Instant.now(), Duration.ofMinutes(15));
        String asCode = PasetoV4Public.sign(iam.getPrivate(), claims.toJson(),
                TokenPurpose.AUTHORIZATION_CODE.footer());

        assertTrue(new TokenVerifier(iam.getPublic()).verify(asCode).isEmpty(),
                "un jeton au pied eg.code.v1 ne doit pas etre accepte par l'API");
    }

    @Test
    @DisplayName("un jeton de rafraichissement presente comme jeton d'acces est refuse")
    void refusesARefreshTokenPresentedAsAnAccessToken() throws Exception {
        // Double barriere : le pied diverge, et le destinataire est l'IAM, pas l'API.
        TokenClaims claims = TokenClaims.issue("examguard-iam", "examguard-iam",
                "mohamed.salah", Roles.ENSEIGNANT, Instant.now(), Duration.ofHours(8));
        String asRefresh = PasetoV4Public.sign(iam.getPrivate(), claims.toJson(),
                TokenPurpose.REFRESH.footer());

        assertTrue(new TokenVerifier(iam.getPublic()).verify(asRefresh).isEmpty(),
                "un jeton de rafraichissement ne doit pas ouvrir l'API");
    }

    @Test
    @DisplayName("un jeton sans pied est refuse, meme signe par la bonne cle")
    void refusesATokenWithNoFooter() throws Exception {
        // Le format d'avant l'introduction de TokenPurpose. Un ancien jeton ne doit pas
        // continuer a passer : ce serait une regression silencieuse du controle.
        TokenClaims claims = TokenClaims.issue("examguard-iam", "examguard-api",
                "mohamed.salah", Roles.ENSEIGNANT, Instant.now(), Duration.ofMinutes(15));
        String noFooter = PasetoV4Public.sign(iam.getPrivate(), claims.toJson(), null);

        assertTrue(new TokenVerifier(iam.getPublic()).verify(noFooter).isEmpty(),
                "un jeton sans pied ne doit plus etre accepte");
    }
}
