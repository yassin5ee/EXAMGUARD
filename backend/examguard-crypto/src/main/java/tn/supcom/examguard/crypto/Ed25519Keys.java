package tn.supcom.examguard.crypto;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Chargement d'une cle de signature Ed25519 depuis un PKCS#8.
 *
 * <p>Le probleme que cette classe resout : le JDK sait lire une cle privee Ed25519,
 * mais n'expose aucun moyen d'en deduire la cle publique. Une cle privee Ed25519 ne
 * contient que sa graine de 32 octets ; la cle publique s'en obtient par une
 * multiplication scalaire sur la courbe, operation que le JDK garde interne.
 *
 * <p>Deux mauvaises reponses a ecarter :
 * <ul>
 *   <li>demander a l'exploitant de configurer les deux cles -- deux valeurs a tenir
 *       coherentes, donc un IAM qui signe un jour des jetons que personne ne verifie ;
 *   <li>lire les premiers octets d'une signature -- une signature Ed25519 vaut
 *       {@code R || S}, ou {@code R} est un point de la courbe, et non la cle publique.
 * </ul>
 *
 * <p>La bonne reponse est de faire le calcul. Bouncy Castle, deja present dans ce
 * module pour Argon2id, l'expose directement. Une seule valeur est donc a configurer,
 * et rien ne peut etre desynchronise.
 */
public final class Ed25519Keys {

    private static final String ED25519 = "Ed25519";

    private Ed25519Keys() {
        throw new AssertionError("classe utilitaire, non instanciable");
    }

    /**
     * Construit la paire de cles a partir du seul PKCS#8 de la cle privee.
     *
     * @param pkcs8 encodage PKCS#8 (DER) d'une cle privee Ed25519
     * @return la paire complete, cle publique recalculee depuis la graine
     */
    public static KeyPair keyPairFromPkcs8(byte[] pkcs8) throws GeneralSecurityException {
        PrivateKey privateKey = KeyFactory.getInstance(ED25519)
                .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        return new KeyPair(publicKeyFromPkcs8(pkcs8), privateKey);
    }

    /** Variante lisant un PKCS#8 encode en base64, forme employee en configuration. */
    public static KeyPair keyPairFromBase64Pkcs8(String base64) throws GeneralSecurityException {
        byte[] pkcs8 = Base64.getDecoder().decode(base64);
        try {
            return keyPairFromPkcs8(pkcs8);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }

    /**
     * Recalcule la cle publique depuis la graine contenue dans le PKCS#8.
     *
     * <p>{@code Ed25519PrivateKeyParameters.generatePublicKey()} effectue la
     * multiplication scalaire ; {@code getEncoded()} rend les 32 octets bruts, exactement
     * la forme qu'emploie PASETO.
     */
    public static PublicKey publicKeyFromPkcs8(byte[] pkcs8) throws GeneralSecurityException {
        try {
            PrivateKeyInfo info = PrivateKeyInfo.getInstance(pkcs8);
            if (!(PrivateKeyFactory.createKey(info) instanceof Ed25519PrivateKeyParameters seed)) {
                throw new GeneralSecurityException("une cle privee Ed25519 est attendue");
            }
            byte[] raw = seed.generatePublicKey().getEncoded();
            return PasetoV4Public.publicKeyFromRaw(raw);
        } catch (IOException | IllegalArgumentException e) {
            throw new GeneralSecurityException("PKCS#8 Ed25519 illisible", e);
        }
    }

    /** @return le PKCS#8 de cette cle privee, en base64 -- forme a ranger en configuration. */
    public static String encodePrivateKey(PrivateKey privateKey) {
        return Base64.getEncoder().encodeToString(privateKey.getEncoded());
    }
}
