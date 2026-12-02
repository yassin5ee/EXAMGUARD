package tn.supcom.examguard.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** PKCE : conformite a la RFC 7636 et refus de toute degradation. */
class PkceTest {

    @Test
    @DisplayName("vecteur d'essai de la RFC 7636, annexe B")
    void matchesTheRfcTestVector() {
        // Le vecteur normatif. S'il passe, un client conforme ecrit dans n'importe quel
        // langage s'entend avec ce serveur ; c'est tout l'interet d'en avoir un.
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        String expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        assertEquals(expected, Pkce.challengeFor(verifier));
        assertTrue(Pkce.verify(verifier, expected));
    }

    @Test
    @DisplayName("le defi fait 43 caracteres de base64url sans remplissage")
    void challengeIsCanonicalBase64Url() {
        String challenge = Pkce.challengeFor("a".repeat(64));

        assertEquals(43, challenge.length());
        assertFalse(challenge.contains("="), "aucun remplissage");
        assertFalse(challenge.contains("+") || challenge.contains("/"),
                "alphabet url, pas l'alphabet standard");
        assertTrue(Pkce.isWellFormedChallenge(challenge));
    }

    @Test
    @DisplayName("un verifieur faux est refuse, meme a un caractere pres")
    void refusesANeighbouringVerifier() {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        String challenge = Pkce.challengeFor(verifier);
        String neighbour = "eBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        assertEquals(verifier.length(), neighbour.length());
        assertFalse(Pkce.verify(neighbour, challenge));
    }

    @Test
    @DisplayName("la methode plain est refusee, meme demandee explicitement")
    void refusesPlain() {
        // OAuth 2.1 retire plain : le defi y est le verifieur, donc l'intercepter
        // revient a intercepter le secret. Un client ne negocie pas a la baisse.
        assertFalse(Pkce.isSupportedMethod("plain"));
        assertFalse(Pkce.isSupportedMethod(null));
        assertFalse(Pkce.isSupportedMethod(""));
        assertTrue(Pkce.isSupportedMethod("S256"));
    }

    @Test
    @DisplayName("la casse de la methode n'est pas negociable")
    void methodIsCaseSensitive() {
        // La RFC fixe la casse. Accepter s256 ouvrirait la porte a d'autres laxismes,
        // et c'est le genre de tolerance qui finit par accepter plain.
        assertFalse(Pkce.isSupportedMethod("s256"));
        assertFalse(Pkce.isSupportedMethod("S256 "));
        assertFalse(Pkce.isSupportedMethod("SHA256"));
    }

    @Test
    @DisplayName("les bornes de longueur du verifieur sont celles de la RFC")
    void enforcesVerifierLength() {
        assertFalse(Pkce.isWellFormedVerifier("a".repeat(42)), "42 : trop court");
        assertTrue(Pkce.isWellFormedVerifier("a".repeat(43)), "43 : minimum admis");
        assertTrue(Pkce.isWellFormedVerifier("a".repeat(128)), "128 : maximum admis");
        assertFalse(Pkce.isWellFormedVerifier("a".repeat(129)), "129 : trop long");
        assertFalse(Pkce.isWellFormedVerifier(null));
    }

    @Test
    @DisplayName("seul l'ensemble non reserve est admis dans un verifieur")
    void enforcesVerifierAlphabet() {
        String base = "a".repeat(42);
        for (char c : new char[]{'+', '/', '=', ' ', '%', '&', '<', '\n', '\0', 'e' + 128}) {
            assertFalse(Pkce.isWellFormedVerifier(base + c),
                    "caractere accepte a tort : " + (int) c);
        }
        for (char c : new char[]{'-', '.', '_', '~', 'Z', 'z', '9'}) {
            assertTrue(Pkce.isWellFormedVerifier(base + c),
                    "caractere refuse a tort : " + c);
        }
    }

    @Test
    @DisplayName("un defi mal forme fait echouer la verification sans exception")
    void refusesMalformedChallengeQuietly() {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        // Aucun de ces cas ne doit remonter en exception : l'appelant est un endpoint
        // HTTP, et une exception y deviendrait un 500 au lieu d'un refus propre.
        assertFalse(Pkce.verify(verifier, null));
        assertFalse(Pkce.verify(verifier, ""));
        assertFalse(Pkce.verify(verifier, "trop-court"));
        assertFalse(Pkce.verify(verifier, "a".repeat(44)));
        assertFalse(Pkce.verify(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM"),
                "alphabet standard la ou l'alphabet url est attendu");
        assertFalse(Pkce.verify(null, Pkce.challengeFor(verifier)));
    }

    @Test
    @DisplayName("un verifieur mal forme ne peut pas servir a calculer un defi")
    void refusesToComputeFromAMalformedVerifier() {
        // Echec bruyant ici, contrairement a verify : calculer un defi est une
        // operation de client, et un client qui s'y trompe doit le savoir.
        assertThrows(IllegalArgumentException.class, () -> Pkce.challengeFor("court"));
        assertThrows(IllegalArgumentException.class, () -> Pkce.challengeFor(null));
        assertThrows(IllegalArgumentException.class,
                () -> Pkce.challengeFor("a".repeat(42) + "+"));
    }

    @Test
    @DisplayName("des verifieurs tires au hasard donnent des defis distincts et verifiables")
    void randomVerifiersRoundTrip() {
        // Ce qu'un vrai client fait : 32 octets d'alea en base64url donnent 43
        // caracteres, soit exactement le minimum de la RFC.
        SecureRandom random = new SecureRandom();
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String previous = null;

        for (int i = 0; i < 64; i++) {
            byte[] entropy = new byte[32];
            random.nextBytes(entropy);
            String verifier = encoder.encodeToString(entropy);
            assertEquals(43, verifier.length());
            assertTrue(Pkce.isWellFormedVerifier(verifier));

            String challenge = Pkce.challengeFor(verifier);
            assertTrue(Pkce.verify(verifier, challenge));
            if (previous != null) {
                assertFalse(Pkce.verify(verifier, previous),
                        "un verifieur ne doit satisfaire que son propre defi");
            }
            previous = challenge;
        }
    }
}
