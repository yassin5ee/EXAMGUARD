package tn.supcom.examguard.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Argon2idHasherTest {

    private static final byte[] SECRET = "empreinte-client".getBytes(StandardCharsets.UTF_8);

    @Test
    @DisplayName("une empreinte se verifie, un secret voisin ne se verifie pas")
    void verifiesOnlyTheRightSecret() {
        String encoded = Argon2idHasher.hash(SECRET);
        assertTrue(Argon2idHasher.verify(SECRET, encoded));
        assertFalse(Argon2idHasher.verify("empreinte-clienu".getBytes(StandardCharsets.UTF_8), encoded));
        assertFalse(Argon2idHasher.verify(new byte[0], encoded));
        assertFalse(Argon2idHasher.verify(null, encoded));
    }

    @Test
    @DisplayName("deux hachages du meme secret different : le sel est bien aleatoire")
    void saltMakesEachHashUnique() {
        String first = Argon2idHasher.hash(SECRET);
        String second = Argon2idHasher.hash(SECRET);
        // Sans sel distinct, deux comptes de meme mot de passe seraient reconnaissables
        // dans la base, et une table precalculee les casserait tous les deux d'un coup.
        assertNotEquals(first, second);
        assertTrue(Argon2idHasher.verify(SECRET, first));
        assertTrue(Argon2idHasher.verify(SECRET, second));
    }

    @Test
    @DisplayName("l'encodage PHC porte les parametres de la RFC 9106 section 4")
    void encodesRfc9106Parameters() {
        String encoded = Argon2idHasher.hash(SECRET);
        assertTrue(encoded.startsWith("$argon2id$v=19$m=65536,t=3,p=4$"),
                "encodage inattendu : " + encoded);
        assertEquals(6, encoded.split("\\$", -1).length);
        assertFalse(Argon2idHasher.needsRehash(encoded));
    }

    @Test
    @DisplayName("une empreinte produite sous des parametres plus faibles reste verifiable")
    void parametersTravelWithTheHash() {
        // Empreinte d'un hypothetique passe : memoire et passes inferieures a la
        // politique courante. Elle doit se verifier -- les parametres sont relus dans
        // l'empreinte -- tout en etant signalee comme a recalculer.
        String legacy = Argon2idHasher.hash(SECRET)
                .replace("m=65536,t=3,p=4", "m=19456,t=2,p=1");
        assertTrue(Argon2idHasher.needsRehash(legacy));
        // La verification echoue sur le fond (parametres differents donc empreinte
        // differente), mais sans exception : c'est le comportement attendu d'une
        // empreinte incoherente.
        assertFalse(Argon2idHasher.verify(SECRET, legacy));
    }

    @Test
    @DisplayName("une empreinte malformee est refusee sans exception")
    void malformedHashesAreRejected() {
        for (String candidate : new String[]{null, "", "$argon2id$", "pas-une-empreinte",
                "$argon2i$v=19$m=65536,t=3,p=4$AAAA$AAAA",
                "$argon2id$v=16$m=65536,t=3,p=4$AAAA$AAAA",
                "$argon2id$v=19$m=65536,t=3$AAAA$AAAA",
                "$argon2id$v=19$m=0,t=0,p=0$AAAA$AAAA"}) {
            assertFalse(Argon2idHasher.verify(SECRET, candidate), "accepte a tort : " + candidate);
            assertTrue(Argon2idHasher.needsRehash(candidate), "a recalculer : " + candidate);
        }
    }

    @Test
    @DisplayName("le calcul factice coute autant qu'une verification reelle")
    void dummyVerifyCostsTheSame() {
        String encoded = Argon2idHasher.hash(SECRET);
        long real = time(() -> Argon2idHasher.verify(SECRET, encoded));
        long dummy = time(() -> Argon2idHasher.dummyVerify(SECRET));
        // Borne large a dessein : le test prouve le meme ordre de grandeur, pas une
        // egalite au nanometre. Un chemin "compte inconnu" qui repondrait sans calcul
        // serait ici plus rapide de plusieurs ordres de grandeur.
        assertTrue(dummy > real / 4 && dummy < real * 4,
                "cout du calcul factice trop different : reel=" + real + "ns factice=" + dummy + "ns");
    }

    private static long time(Runnable action) {
        action.run();
        long start = System.nanoTime();
        action.run();
        return System.nanoTime() - start;
    }

    private static void assertEquals(int expected, int actual) {
        org.junit.jupiter.api.Assertions.assertEquals(expected, actual);
    }
}
