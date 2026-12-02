package tn.supcom.examguard.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TokenClaimsTest {

    private static final Instant NOW = Instant.parse("2026-12-02T10:00:00Z");
    private static final String ISS = "examguard-iam";
    private static final String AUD = "examguard-api";

    private static TokenClaims sample() {
        return TokenClaims.issue(ISS, AUD, "alice", Roles.ENSEIGNANT, NOW, Duration.ofMinutes(15));
    }

    @Test
    @DisplayName("aller-retour JSON fidele")
    void roundTrip() {
        TokenClaims original = sample();
        TokenClaims parsed = TokenClaims.fromJson(original.toJson()).orElseThrow();
        assertEquals(original, parsed);
    }

    @Test
    @DisplayName("un role inconnu est refuse a la construction comme a la relecture")
    void unknownRoleIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> new TokenClaims(
                ISS, AUD, "alice", "SUPERUTILISATEUR", "jti", NOW, NOW.plusSeconds(60)));

        // Meme signe par le bon emetteur, un jeton au role inconnu ne passe pas : la
        // signature prouve l'origine, pas la coherence du contenu.
        String forged = "{\"iss\":\"" + ISS + "\",\"aud\":\"" + AUD + "\",\"sub\":\"alice\","
                + "\"role\":\"SUPERUTILISATEUR\",\"jti\":\"j\",\"iat\":\"" + NOW
                + "\",\"exp\":\"" + NOW.plusSeconds(60) + "\"}";
        assertTrue(TokenClaims.fromJson(forged.getBytes(StandardCharsets.UTF_8)).isEmpty());
    }

    @Test
    @DisplayName("une expiration anterieure a l'emission est refusee")
    void expiryMustFollowIssuance() {
        assertThrows(IllegalArgumentException.class, () -> new TokenClaims(
                ISS, AUD, "alice", Roles.AUDITEUR, "jti", NOW, NOW));
        assertThrows(IllegalArgumentException.class, () -> new TokenClaims(
                ISS, AUD, "alice", Roles.AUDITEUR, "jti", NOW, NOW.minusSeconds(1)));
    }

    @Test
    @DisplayName("une revendication obligatoire absente est refusee")
    void mandatoryClaimsAreRequired() {
        for (String incomplete : new String[]{
                "{\"aud\":\"a\",\"sub\":\"s\",\"role\":\"AUDITEUR\",\"jti\":\"j\",\"iat\":\"" + NOW + "\",\"exp\":\"" + NOW.plusSeconds(9) + "\"}",
                "{\"iss\":\"i\",\"sub\":\"s\",\"role\":\"AUDITEUR\",\"jti\":\"j\",\"iat\":\"" + NOW + "\",\"exp\":\"" + NOW.plusSeconds(9) + "\"}",
                "{\"iss\":\"i\",\"aud\":\"a\",\"role\":\"AUDITEUR\",\"jti\":\"j\",\"iat\":\"" + NOW + "\",\"exp\":\"" + NOW.plusSeconds(9) + "\"}",
                "{}", "[]", "pas du json", ""}) {
            assertTrue(TokenClaims.fromJson(incomplete.getBytes(StandardCharsets.UTF_8)).isEmpty(),
                    "accepte a tort : " + incomplete);
        }
        assertTrue(TokenClaims.fromJson(null).isEmpty());
    }

    @Test
    @DisplayName("un jeton expire n'est plus acceptable")
    void expiredTokenIsRefused() {
        TokenClaims claims = sample();
        assertTrue(claims.isAcceptableAt(NOW, ISS, AUD));
        assertTrue(claims.isAcceptableAt(NOW.plusSeconds(14 * 60), ISS, AUD));
        // 15 min + 30 s de tolerance d'horloge, et une seconde de plus.
        assertFalse(claims.isAcceptableAt(NOW.plusSeconds(15 * 60 + 31), ISS, AUD));
    }

    @Test
    @DisplayName("la tolerance d'horloge couvre une derive de trente secondes")
    void clockSkewIsTolerated() {
        TokenClaims claims = sample();
        // Horloge de l'API en retard sur celle de l'IAM : le jeton parait pas encore emis.
        assertTrue(claims.isAcceptableAt(NOW.minusSeconds(29), ISS, AUD));
        assertFalse(claims.isAcceptableAt(NOW.minusSeconds(31), ISS, AUD));
    }

    @Test
    @DisplayName("un jeton emis pour un autre destinataire est refuse")
    void audienceAndIssuerAreChecked() {
        TokenClaims claims = sample();
        // Un jeton valide pour une autre application du meme IAM ne doit pas ouvrir
        // celle-ci : sans ce controle, un jeton d'une API tierce serait rejoue ici.
        assertFalse(claims.isAcceptableAt(NOW, ISS, "une-autre-api"));
        assertFalse(claims.isAcceptableAt(NOW, "un-autre-iam", AUD));
    }

    @Test
    @DisplayName("chaque jeton porte un identifiant unique")
    void eachTokenHasItsOwnIdentifier() {
        // Prerequis d'un futur registre anti-rejeu ou de revocation unitaire.
        assertFalse(sample().tokenId().equals(sample().tokenId()));
    }
}
