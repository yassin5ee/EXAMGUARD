package tn.supcom.examguard.crypto;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasetoV4PublicTest {

    private static KeyPair issuer;
    private static KeyPair other;
    private static final byte[] PAYLOAD = "{\"sub\":\"alice\",\"role\":\"AUDITEUR\"}"
            .getBytes(StandardCharsets.UTF_8);

    @BeforeAll
    static void keys() throws Exception {
        issuer = PasetoV4Public.generateKeyPair();
        other = PasetoV4Public.generateKeyPair();
    }

    @Test
    @DisplayName("un jeton signe se verifie et rend sa charge utile a l'identique")
    void roundTrip() throws Exception {
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, null);
        assertTrue(token.startsWith("v4.public."));
        assertArrayEquals(PAYLOAD,
                PasetoV4Public.verify(issuer.getPublic(), token, null).orElseThrow());
    }

    @Test
    @DisplayName("la charge utile n'est pas chiffree : elle est lisible sans la cle")
    void payloadIsReadableWithoutAnyKey() throws Exception {
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, null);
        byte[] body = Base64.getUrlDecoder().decode(token.substring("v4.public.".length()));
        String readable = new String(body, 0, body.length - PasetoV4Public.SIGNATURE_BYTES,
                StandardCharsets.UTF_8);
        // Propriete assumee de v4.public, et la raison pour laquelle aucune donnee
        // confidentielle ne figure dans les revendications.
        assertEquals(new String(PAYLOAD, StandardCharsets.UTF_8), readable);
    }

    @Test
    @DisplayName("la cle d'un autre emetteur ne verifie pas le jeton")
    void wrongKeyIsRejected() throws Exception {
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, null);
        assertTrue(PasetoV4Public.verify(other.getPublic(), token, null).isEmpty());
    }

    @Test
    @DisplayName("alterer un seul bit de la charge utile invalide la signature")
    void tamperedPayloadIsRejected() throws Exception {
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, null);
        String body = token.substring("v4.public.".length());
        byte[] decoded = Base64.getUrlDecoder().decode(body);
        for (int bit = 0; bit < 8 * decoded.length; bit++) {
            byte[] altered = decoded.clone();
            altered[bit / 8] ^= (byte) (1 << (bit % 8));
            String forged = "v4.public."
                    + Base64.getUrlEncoder().withoutPadding().encodeToString(altered);
            assertTrue(PasetoV4Public.verify(issuer.getPublic(), forged, null).isEmpty(),
                    "bit altere accepte : " + bit);
        }
    }

    @Test
    @DisplayName("aucune autre version ni aucun autre objectif n'est accepte")
    void onlyV4PublicIsAccepted() throws Exception {
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, null);
        String body = token.substring("v4.public.".length());
        // C'est la contre-partie des attaques alg:none et de la confusion RS256/HS256
        // sur JWT : ici l'algorithme est dans la version, et la version est verifiee.
        for (String header : new String[]{"v4.local.", "v2.public.", "v3.public.",
                "v4.PUBLIC.", "v5.public.", "public.v4.", "v4."}) {
            assertTrue(PasetoV4Public.verify(issuer.getPublic(), header + body, null).isEmpty(),
                    "en-tete accepte a tort : " + header);
        }
    }

    @Test
    @DisplayName("un encodage non canonique est refuse")
    void nonCanonicalEncodingIsRejected() throws Exception {
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, null);
        String body = token.substring("v4.public.".length());
        // Remplissage explicite, alphabet standard : deux ecritures du meme jeton
        // casseraient tout registre anti-rejeu indexe sur la chaine.
        assertTrue(PasetoV4Public.verify(issuer.getPublic(), "v4.public." + body + "=", null).isEmpty());
        String standard = Base64.getEncoder().withoutPadding()
                .encodeToString(Base64.getUrlDecoder().decode(body));
        if (standard.indexOf('+') >= 0 || standard.indexOf('/') >= 0) {
            assertTrue(PasetoV4Public.verify(issuer.getPublic(), "v4.public." + standard, null).isEmpty());
        }
    }

    @Test
    @DisplayName("le pied est authentifie : le modifier invalide le jeton")
    void footerIsAuthenticated() throws Exception {
        byte[] footer = "kid=2026-12".getBytes(StandardCharsets.UTF_8);
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, footer);
        assertTrue(PasetoV4Public.verify(issuer.getPublic(), token, footer).isPresent());

        byte[] substituted = "kid=2025-01".getBytes(StandardCharsets.UTF_8);
        assertTrue(PasetoV4Public.verify(issuer.getPublic(), token, substituted).isEmpty());
        // Pied present mais non attendu, et inversement : les deux sont des refus.
        assertTrue(PasetoV4Public.verify(issuer.getPublic(), token, null).isEmpty());
    }

    @Test
    @DisplayName("deplacer des octets de la charge utile vers le pied ne passe pas")
    void paePreventsFieldConfusion() throws Exception {
        // Sans prefixage des longueurs dans la PAE, "ab"+"c" et "a"+"bc" signeraient
        // la meme suite d'octets. C'est exactement ce que ce test interdit.
        byte[] left = "ab".getBytes(StandardCharsets.UTF_8);
        byte[] right = "c".getBytes(StandardCharsets.UTF_8);
        String token = PasetoV4Public.sign(issuer.getPrivate(), left, right);

        byte[] shiftedPayload = "a".getBytes(StandardCharsets.UTF_8);
        byte[] shiftedFooter = "bc".getBytes(StandardCharsets.UTF_8);
        String forged = PasetoV4Public.sign(issuer.getPrivate(), shiftedPayload, shiftedFooter);
        assertFalse(token.equals(forged));
        assertTrue(PasetoV4Public.verify(issuer.getPublic(), token, shiftedFooter).isEmpty());
    }

    @Test
    @DisplayName("la cle publique brute de 32 octets fait un aller-retour fidele")
    void rawPublicKeyRoundTrip() throws Exception {
        byte[] raw = PasetoV4Public.rawPublicKey(issuer.getPublic());
        assertEquals(PasetoV4Public.PUBLIC_KEY_BYTES, raw.length);

        // Reconstruite depuis les octets bruts, la cle doit verifier les memes jetons :
        // c'est ce qui rend ces jetons lisibles par une implementation PASETO tierce.
        PublicKey rebuilt = PasetoV4Public.publicKeyFromRaw(raw);
        String token = PasetoV4Public.sign(issuer.getPrivate(), PAYLOAD, null);
        assertTrue(PasetoV4Public.verify(rebuilt, token, null).isPresent());
        assertArrayEquals(raw, PasetoV4Public.rawPublicKey(rebuilt));

        PublicKey decoded = PasetoV4Public.decodePublicKey(
                PasetoV4Public.encodePublicKey(issuer.getPublic()));
        assertTrue(PasetoV4Public.verify(decoded, token, null).isPresent());
    }

    @Test
    @DisplayName("entrees degenerees : aucune exception, un refus")
    void malformedInputsAreRejectedQuietly() {
        for (String candidate : new String[]{"", ".", "v4.public.", "v4.public.!!!",
                "v4.public.AAAA", "v4.public.AAAA.BBBB.CCCC", "not a token"}) {
            Optional<byte[]> result = PasetoV4Public.verify(issuer.getPublic(), candidate, null);
            assertTrue(result.isEmpty(), "accepte a tort : " + candidate);
        }
        assertTrue(PasetoV4Public.verify(issuer.getPublic(), null, null).isEmpty());
        assertTrue(PasetoV4Public.verify(null, "v4.public.AAAA", null).isEmpty());
    }
}
