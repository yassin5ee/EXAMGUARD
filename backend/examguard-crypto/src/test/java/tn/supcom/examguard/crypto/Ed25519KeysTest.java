package tn.supcom.examguard.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Ed25519KeysTest {

    @Test
    @DisplayName("la cle publique est recalculee depuis le seul PKCS#8 de la cle privee")
    void derivesPublicKeyFromPrivateKeyAlone() throws Exception {
        KeyPair original = PasetoV4Public.generateKeyPair();
        String pkcs8 = Ed25519Keys.encodePrivateKey(original.getPrivate());

        // C'est la propriete qui permet de ne configurer QU'UNE valeur sur l'IAM.
        KeyPair reloaded = Ed25519Keys.keyPairFromBase64Pkcs8(pkcs8);
        assertArrayEquals(PasetoV4Public.rawPublicKey(original.getPublic()),
                PasetoV4Public.rawPublicKey(reloaded.getPublic()));

        byte[] payload = "{\"sub\":\"bob\"}".getBytes(StandardCharsets.UTF_8);
        String token = PasetoV4Public.sign(reloaded.getPrivate(), payload, null);
        assertTrue(PasetoV4Public.verify(original.getPublic(), token, null).isPresent(),
                "un jeton signe par la cle rechargee doit se verifier avec la cle d'origine");
    }

    @Test
    @DisplayName("un PKCS#8 qui n'est pas une cle Ed25519 est refuse")
    void rejectsForeignKeyMaterial() {
        byte[] garbage = new byte[48];
        assertThrows(Exception.class, () -> Ed25519Keys.keyPairFromPkcs8(garbage));
    }
}
