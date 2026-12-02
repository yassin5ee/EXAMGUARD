package tn.supcom.examguard.crypto;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.EdECPublicKey;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.Base64;
import java.util.Optional;

/**
 * Jetons PASETO v4.public : charge utile signee en Ed25519, jamais chiffree.
 *
 * <p>Cette classe ne connait que des octets. Le sens des revendications est l'affaire
 * de la couche applicative ({@code TokenClaims}), ce qui evite a ce module une
 * dependance vers une bibliotheque JSON.
 *
 * <p><b>Pourquoi PASETO et non JWT.</b> Un JWT porte l'algorithme dans son en-tete,
 * et c'est de la que viennent les deux familles d'attaques connues : {@code alg:none}
 * et la confusion RS256/HS256. Le format PASETO fixe l'algorithme dans la version :
 * {@code v4.public} veut dire Ed25519, un point. Il n'y a pas de champ a negocier,
 * donc rien a confondre. La verification refuse ici explicitement toute autre
 * version et tout autre objectif.
 *
 * <p><b>v4.public et non v4.local</b> : le jeton est signe, pas chiffre. L'API doit
 * pouvoir le verifier sans detenir de secret partage avec l'IAM -- elle n'a que la
 * cle publique. Un secret symetrique partage entre les deux applications aurait
 * permis a l'API de fabriquer des jetons, ce que la separation des roles interdit.
 *
 * <p>Format d'un jeton, conforme a la specification :
 * <pre>
 *   v4.public.BASE64URL(charge_utile || signature)[.BASE64URL(pied)]
 *   signature = Ed25519(cle_privee, PAE(["v4.public.", charge_utile, pied, implicite]))
 * </pre>
 */
public final class PasetoV4Public {

    /** En-tete du seul objectif admis. Le point final en fait partie : il entre dans la PAE. */
    public static final String HEADER = "v4.public.";

    /** Taille d'une signature Ed25519, en octets. */
    public static final int SIGNATURE_BYTES = 64;

    /** Taille d'une cle publique Ed25519 au format brut de la specification. */
    public static final int PUBLIC_KEY_BYTES = 32;

    private static final String ED25519 = "Ed25519";
    private static final byte[] HEADER_BYTES = HEADER.getBytes(StandardCharsets.UTF_8);
    private static final byte[] NO_FOOTER = new byte[0];
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_DECODER = Base64.getUrlDecoder();

    private PasetoV4Public() {
        throw new AssertionError("classe utilitaire, non instanciable");
    }

    /** @return une paire de cles Ed25519 fraiche, utilisable pour signer des jetons. */
    public static KeyPair generateKeyPair() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(ED25519).generateKeyPair();
    }

    /**
     * Signe une charge utile et rend le jeton.
     *
     * @param signingKey cle privee Ed25519 de l'emetteur
     * @param payload    octets a signer ; ils voyagent en clair, lisibles de tous
     * @param footer     pied facultatif, authentifie mais non chiffre ; {@code null} pour aucun
     */
    public static String sign(PrivateKey signingKey, byte[] payload, byte[] footer)
            throws GeneralSecurityException {
        byte[] tail = footer == null ? NO_FOOTER : footer;
        Signature signature = Signature.getInstance(ED25519);
        signature.initSign(signingKey);
        signature.update(preAuthenticationEncoding(HEADER_BYTES, payload, tail, NO_FOOTER));
        byte[] signed = signature.sign();

        byte[] body = new byte[payload.length + signed.length];
        System.arraycopy(payload, 0, body, 0, payload.length);
        System.arraycopy(signed, 0, body, payload.length, signed.length);

        String token = HEADER + B64.encodeToString(body);
        return tail.length == 0 ? token : token + "." + B64.encodeToString(tail);
    }

    /**
     * Verifie un jeton et rend sa charge utile.
     *
     * <p>Rend {@link Optional#empty()} pour <em>toute</em> raison de refus -- version
     * inattendue, objectif inattendue, encodage non canonique, signature invalide, pied
     * different de celui attendu. L'appelant n'a pas a distinguer ces cas, et ne doit
     * surtout pas les renvoyer au client : la cause d'un refus d'authentification est
     * une information utile a un attaquant (ES-ERR-01).
     *
     * @param verificationKey cle publique Ed25519 de l'emetteur
     * @param token           jeton presente par le client
     * @param expectedFooter  pied attendu, compare en temps constant ; {@code null} si aucun
     */
    public static Optional<byte[]> verify(PublicKey verificationKey, String token, byte[] expectedFooter) {
        if (verificationKey == null || token == null) {
            return Optional.empty();
        }
        byte[] wanted = expectedFooter == null ? NO_FOOTER : expectedFooter;

        // Le separateur est le point : au plus quatre champs, et aucun champ vide.
        String[] parts = token.split("\\.", -1);
        if (parts.length < 3 || parts.length > 4
                || !"v4".equals(parts[0]) || !"public".equals(parts[1])) {
            return Optional.empty();
        }

        byte[] body = decodeCanonical(parts[2]);
        byte[] footer = parts.length == 4 ? decodeCanonical(parts[3]) : NO_FOOTER;
        if (body == null || footer == null || body.length < SIGNATURE_BYTES
                || !MessageDigest.isEqual(footer, wanted)) {
            return Optional.empty();
        }

        int payloadLength = body.length - SIGNATURE_BYTES;
        byte[] payload = new byte[payloadLength];
        byte[] signature = new byte[SIGNATURE_BYTES];
        System.arraycopy(body, 0, payload, 0, payloadLength);
        System.arraycopy(body, payloadLength, signature, 0, SIGNATURE_BYTES);

        try {
            Signature verifier = Signature.getInstance(ED25519);
            verifier.initVerify(verificationKey);
            verifier.update(preAuthenticationEncoding(HEADER_BYTES, payload, footer, NO_FOOTER));
            return verifier.verify(signature) ? Optional.of(payload) : Optional.empty();
        } catch (GeneralSecurityException e) {
            return Optional.empty();
        }
    }

    /**
     * Encode une cle publique Ed25519 dans la forme brute de 32 octets qu'emploie la
     * specification PASETO : la coordonnee y en petit-boutien, dont le bit de poids
     * fort du dernier octet porte la parite de x.
     *
     * <p>Le JDK n'expose les cles qu'en X.509 ; cette conversion est ce qui rend les
     * jetons verifiables par une implementation PASETO tierce.
     */
    public static byte[] rawPublicKey(PublicKey publicKey) {
        if (!(publicKey instanceof EdECPublicKey edwards)) {
            throw new IllegalArgumentException("une cle publique Ed25519 est attendue");
        }
        EdECPoint point = edwards.getPoint();
        byte[] bigEndian = point.getY().toByteArray();
        byte[] raw = new byte[PUBLIC_KEY_BYTES];
        for (int i = 0; i < PUBLIC_KEY_BYTES && i < bigEndian.length; i++) {
            raw[i] = bigEndian[bigEndian.length - 1 - i];
        }
        if (point.isXOdd()) {
            raw[PUBLIC_KEY_BYTES - 1] |= (byte) 0x80;
        }
        return raw;
    }

    /** Operation inverse de {@link #rawPublicKey(PublicKey)}. */
    public static PublicKey publicKeyFromRaw(byte[] raw) throws GeneralSecurityException {
        if (raw == null || raw.length != PUBLIC_KEY_BYTES) {
            throw new IllegalArgumentException("une cle publique Ed25519 brute fait 32 octets");
        }
        byte[] littleEndian = raw.clone();
        boolean xOdd = (littleEndian[PUBLIC_KEY_BYTES - 1] & 0x80) != 0;
        littleEndian[PUBLIC_KEY_BYTES - 1] &= (byte) 0x7F;

        byte[] bigEndian = new byte[PUBLIC_KEY_BYTES];
        for (int i = 0; i < PUBLIC_KEY_BYTES; i++) {
            bigEndian[i] = littleEndian[PUBLIC_KEY_BYTES - 1 - i];
        }
        EdECPoint point = new EdECPoint(xOdd, new BigInteger(1, bigEndian));
        return KeyFactory.getInstance(ED25519)
                .generatePublic(new EdECPublicKeySpec(NamedParameterSpec.ED25519, point));
    }

    /** @return la cle publique brute en base64url sans remplissage, forme publiee par l'IAM. */
    public static String encodePublicKey(PublicKey publicKey) {
        return B64.encodeToString(rawPublicKey(publicKey));
    }

    /** Lit une cle publique produite par {@link #encodePublicKey(PublicKey)}. */
    public static PublicKey decodePublicKey(String base64Url) throws GeneralSecurityException {
        byte[] raw = decodeCanonical(base64Url);
        if (raw == null) {
            throw new IllegalArgumentException("cle publique mal encodee");
        }
        return publicKeyFromRaw(raw);
    }

    /**
     * Refuse tout encodage non canonique : remplissage explicite, alphabet standard au
     * lieu de l'alphabet URL, caracteres hors alphabet. Sans ce refus, un meme jeton
     * admettrait plusieurs ecritures, et un registre anti-rejeu indexe sur la chaine
     * pourrait etre contourne par une simple reecriture.
     */
    private static byte[] decodeCanonical(String value) {
        if (value.isEmpty() || value.indexOf('=') >= 0
                || value.indexOf('+') >= 0 || value.indexOf('/') >= 0) {
            return null;
        }
        try {
            byte[] decoded = B64_DECODER.decode(value);
            return B64.encodeToString(decoded).equals(value) ? decoded : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Pre-Authentication Encoding de la specification PASETO.
     *
     * <pre>
     *   PAE(p) = LE64(|p|) || LE64(|p[0]|) || p[0] || LE64(|p[1]|) || p[1] || ...
     * </pre>
     *
     * <p>Chaque longueur prefixe son champ, de sorte que deux decoupages differents ne
     * puissent jamais produire la meme suite d'octets. Sans ce prefixage, deplacer un
     * caractere de la charge utile vers le pied laisserait la signature valide.
     */
    private static byte[] preAuthenticationEncoding(byte[]... pieces) {
        int size = Long.BYTES;
        for (byte[] piece : pieces) {
            size += Long.BYTES + piece.length;
        }
        ByteBuffer buffer = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putLong(pieces.length);
        for (byte[] piece : pieces) {
            buffer.putLong(piece.length);
            buffer.put(piece);
        }
        return buffer.array();
    }
}
