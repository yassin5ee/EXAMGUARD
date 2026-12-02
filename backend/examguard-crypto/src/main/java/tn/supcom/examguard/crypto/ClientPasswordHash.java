package tn.supcom.examguard.crypto;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Pre-hachage SHA3-224 effectue par le client avant l'envoi.
 *
 * <p>Le client n'envoie jamais le mot de passe : il envoie
 * {@code SHA3-224(mot_de_passe)} en hexadecimal, et c'est cette valeur que le serveur
 * traite ensuite comme un secret opaque, a hacher par {@link Argon2idHasher}.
 *
 * <p><b>Ce que cela apporte, et ce que cela n'apporte pas.</b> Soyons precis, la
 * question est attendue. Cette etape ne renforce <em>pas</em> la resistance au
 * cassage : l'empreinte transmise devient le secret effectif, et qui l'intercepte
 * peut s'authentifier sans connaitre le mot de passe. Son interet est ailleurs, et il
 * est reel : le mot de passe en clair n'existe nulle part cote serveur. Ni en memoire
 * du conteneur, ni dans un journal de requete, ni dans un vidage memoire, ni dans une
 * trace d'exception. Comme les utilisateurs reutilisent leurs mots de passe, une fuite
 * cote serveur n'expose donc pas leurs autres comptes. C'est une mesure de
 * confinement, pas de robustesse -- la robustesse, c'est Argon2id qui l'apporte,
 * cote serveur, et elle reste indispensable.
 *
 * <p>Le canal reste protege par TLS 1.3 : cette etape ne remplace pas le transport.
 *
 * <p>SHA3-224 et non SHA-256 : c'est la famille Keccak, de construction en eponge,
 * structurellement differente de SHA-2. 224 bits suffisent amplement pour une entree
 * de fonction de derivation, et la sortie de 56 caracteres hexadecimaux est de
 * longueur fixe -- donc independante de la longueur du mot de passe, qui ne fuit pas.
 */
public final class ClientPasswordHash {

    /** Longueur de l'empreinte, en octets (224 bits). */
    public static final int HASH_BYTES = 28;

    /** Longueur de sa representation hexadecimale. */
    public static final int HEX_LENGTH = 2 * HASH_BYTES;

    private static final String ALGORITHM = "SHA3-224";
    private static final HexFormat HEX = HexFormat.of();

    private ClientPasswordHash() {
        throw new AssertionError("classe utilitaire, non instanciable");
    }

    /**
     * Implementation de reference du calcul attendu du client.
     *
     * <p>Utile aux tests, aux outils d'administration et a la documentation du contrat.
     * En production ce calcul a lieu dans le navigateur ; le serveur ne recoit que son
     * resultat.
     *
     * <p>Le tableau de caracteres est efface avant le retour : un {@code String} serait
     * reste dans le tas jusqu'au prochain ramassage, hors de tout controle.
     */
    public static String of(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("mot de passe vide");
        }
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        try {
            return HEX.formatHex(MessageDigest.getInstance(ALGORITHM).digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(ALGORITHM + " indisponible", e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
            encoded.clear();
        }
    }

    /**
     * Valide et decode l'empreinte presentee par un client.
     *
     * <p>La forme est contrainte avant tout calcul : exactement 56 caracteres
     * hexadecimaux. Un champ libre arriverait sinon jusqu'a Argon2id, ou une entree de
     * plusieurs mebioctets couterait 64 Mio de memoire par tentative -- un deni de
     * service a cout nul pour l'attaquant (ES-DSP).
     *
     * @return les 28 octets de l'empreinte
     * @throws IllegalArgumentException si la forme n'est pas celle attendue
     */
    public static byte[] decode(String hex) {
        if (hex == null || hex.length() != HEX_LENGTH) {
            throw new IllegalArgumentException("une empreinte SHA3-224 fait "
                    + HEX_LENGTH + " caracteres hexadecimaux");
        }
        String normalized = hex.toLowerCase(Locale.ROOT);
        for (int i = 0; i < normalized.length(); i++) {
            char c = normalized.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
                throw new IllegalArgumentException("caractere non hexadecimal dans l'empreinte");
            }
        }
        return HEX.parseHex(normalized);
    }

    /** @return {@code true} si cette chaine a la forme d'une empreinte SHA3-224. */
    public static boolean isWellFormed(String hex) {
        try {
            decode(hex);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
