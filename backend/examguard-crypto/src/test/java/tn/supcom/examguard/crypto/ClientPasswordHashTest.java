package tn.supcom.examguard.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClientPasswordHashTest {

    @Test
    @DisplayName("vecteur SHA3-224 connu : l'empreinte vide de la FIPS 202")
    void matchesKnownVector() throws Exception {
        // Vecteur de reference du NIST pour SHA3-224 sur une entree vide.
        String expected = "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7";
        assertEquals(expected, HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA3-224").digest(new byte[0])));
    }

    @Test
    @DisplayName("l'empreinte fait 56 caracteres hexadecimaux, quelle que soit l'entree")
    void lengthIsIndependentOfPasswordLength() {
        String shortOne = ClientPasswordHash.of("a".toCharArray());
        String longOne = ClientPasswordHash.of("a".repeat(4096).toCharArray());
        // Longueur fixe : la longueur du mot de passe ne fuit pas par celle du champ.
        assertEquals(ClientPasswordHash.HEX_LENGTH, shortOne.length());
        assertEquals(ClientPasswordHash.HEX_LENGTH, longOne.length());
    }

    @Test
    @DisplayName("l'implementation de reference concorde avec SHA3-224 du JDK")
    void referenceImplementationMatchesTheDigest() throws Exception {
        byte[] direct = MessageDigest.getInstance("SHA3-224")
                .digest("Tr3m0x!2026".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertArrayEquals(direct, ClientPasswordHash.decode(
                ClientPasswordHash.of("Tr3m0x!2026".toCharArray())));
    }

    @Test
    @DisplayName("la casse est acceptee a l'entree, la forme est normalisee")
    void acceptsEitherCase() {
        String lower = ClientPasswordHash.of("motdepasse".toCharArray());
        assertArrayEquals(ClientPasswordHash.decode(lower),
                ClientPasswordHash.decode(lower.toUpperCase(java.util.Locale.ROOT)));
    }

    @Test
    @DisplayName("toute forme autre que 56 caracteres hexadecimaux est refusee")
    void rejectsAnythingElse() {
        String valid = ClientPasswordHash.of("x".toCharArray());
        // Le champ est contraint AVANT Argon2id : sans cela une entree de plusieurs
        // mebioctets couterait 64 Mio de memoire serveur par tentative.
        for (String candidate : new String[]{null, "", "abc", valid + "0", valid.substring(1),
                valid.substring(0, 55) + "g", valid.substring(0, 55) + " ",
                "0".repeat(10_000)}) {
            assertFalse(ClientPasswordHash.isWellFormed(candidate), "accepte a tort : " + candidate);
            assertThrows(IllegalArgumentException.class, () -> ClientPasswordHash.decode(candidate));
        }
        assertTrue(ClientPasswordHash.isWellFormed(valid));
    }

    @Test
    @DisplayName("un mot de passe vide est refuse des le calcul")
    void rejectsEmptyPassword() {
        assertThrows(IllegalArgumentException.class, () -> ClientPasswordHash.of(new char[0]));
        assertThrows(IllegalArgumentException.class, () -> ClientPasswordHash.of(null));
    }
}
