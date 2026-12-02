package tn.supcom.examguard.crypto;

import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;

/**
 * Hachage de mots de passe par Argon2id.
 *
 * <p>Parametres : seconde option recommandee par la RFC 9106, section 4 -- 64 Mio de
 * memoire, trois passes, quatre voies parallelas, sel de 16 octets, empreinte de
 * 32 octets. La premiere option de la RFC demande 2 Gio et n'est pas tenable pour un
 * serveur d'applications qui traite plusieurs connexions simultanees.
 *
 * <p><b>Pourquoi Argon2id et non PBKDF2 ou bcrypt.</b> Argon2id est lauréat de la
 * Password Hashing Competition et le seul des trois a etre couteux en <em>memoire</em>
 * autant qu'en temps. C'est ce qui le rend resistant au calcul sur GPU et sur circuit
 * dedie : paralleliser mille essais demande mille fois 64 Mio, pas mille coeurs.
 * La variante {@code id} est celle que la RFC 9106 recommande par defaut, car elle
 * combine la resistance aux attaques par canal auxiliaire de {@code i} et la
 * resistance au compromis temps-memoire de {@code d}.
 *
 * <p>Le resultat est encode au format PHC, celui qu'emploient les bibliotheques de
 * reference :
 * <pre>
 *   $argon2id$v=19$m=65536,t=3,p=4$&lt;sel&gt;$&lt;empreinte&gt;
 * </pre>
 * Les parametres voyagent donc avec l'empreinte. C'est ce qui permet de les durcir
 * plus tard sans invalider les comptes existants : {@link #needsRehash(String)} dit
 * quelles empreintes sont en retard sur la politique courante, et elles sont
 * recalculees a la prochaine connexion reussie.
 */
public final class Argon2idHasher {

    /** Memoire par calcul, en kibioctets (64 Mio). */
    public static final int MEMORY_KIB = 65_536;

    /** Nombre de passes sur la memoire. */
    public static final int ITERATIONS = 3;

    /** Nombre de voies parallelas. */
    public static final int PARALLELISM = 4;

    /** Longueur du sel, en octets. */
    public static final int SALT_BYTES = 16;

    /** Longueur de l'empreinte, en octets. */
    public static final int HASH_BYTES = 32;

    private static final String ALGORITHM = "argon2id";
    private static final int VERSION = Argon2Parameters.ARGON2_VERSION_13;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder B64 = Base64.getEncoder().withoutPadding();
    private static final Base64.Decoder B64_DECODER = Base64.getDecoder();

    private Argon2idHasher() {
        throw new AssertionError("classe utilitaire, non instanciable");
    }

    /**
     * Hache un secret et rend son encodage PHC.
     *
     * @param secret octets a hacher. Dans ce projet c'est l'empreinte SHA3-224 calculee
     *               par le client ({@link ClientPasswordHash}), jamais un mot de passe
     *               en clair -- le serveur n'en voit aucun.
     */
    public static String hash(byte[] secret) {
        byte[] salt = new byte[SALT_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        return encode(salt, derive(secret, salt, MEMORY_KIB, ITERATIONS, PARALLELISM),
                MEMORY_KIB, ITERATIONS, PARALLELISM);
    }

    /**
     * Verifie un secret contre une empreinte encodee.
     *
     * <p>Les parametres sont relus dans l'empreinte, et non pris dans les constantes de
     * cette classe : une empreinte produite sous d'anciens parametres reste donc
     * verifiable. La comparaison finale passe par {@link MessageDigest#isEqual} pour ne
     * pas fuir, par son temps d'execution, la longueur du prefixe correct.
     *
     * @return {@code false} pour toute empreinte illisible, inconnue ou non concordante
     */
    public static boolean verify(byte[] secret, String encoded) {
        Parsed parsed = parse(encoded);
        if (parsed == null || secret == null) {
            return false;
        }
        byte[] candidate = derive(secret, parsed.salt(), parsed.memoryKib(),
                parsed.iterations(), parsed.parallelism());
        return MessageDigest.isEqual(candidate, parsed.hash());
    }

    /**
     * @return {@code true} si cette empreinte a ete produite sous des parametres plus
     *         faibles que la politique courante, et merite d'etre recalculee.
     */
    public static boolean needsRehash(String encoded) {
        Parsed parsed = parse(encoded);
        return parsed == null || parsed.memoryKib() < MEMORY_KIB
                || parsed.iterations() < ITERATIONS || parsed.parallelism() < PARALLELISM;
    }

    /**
     * Calcul factice, de cout identique a une verification reelle.
     *
     * <p>Appele lorsque le compte demande n'existe pas. Sans lui, une connexion sur un
     * identifiant inconnu repondrait beaucoup plus vite qu'une connexion sur un
     * identifiant connu, et la difference suffirait a enumerer les comptes (ES-AUT).
     */
    public static void dummyVerify(byte[] secret) {
        byte[] salt = new byte[SALT_BYTES];
        derive(secret == null ? new byte[HASH_BYTES] : secret, salt,
                MEMORY_KIB, ITERATIONS, PARALLELISM);
    }

    private static byte[] derive(byte[] secret, byte[] salt, int memoryKib, int iterations, int parallelism) {
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(VERSION)
                .withMemoryAsKB(memoryKib)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .withSalt(salt)
                .build());
        byte[] out = new byte[HASH_BYTES];
        generator.generateBytes(secret, out);
        return out;
    }

    private static String encode(byte[] salt, byte[] hash, int memoryKib, int iterations, int parallelism) {
        return "$" + ALGORITHM + "$v=" + VERSION
                + "$m=" + memoryKib + ",t=" + iterations + ",p=" + parallelism
                + "$" + B64.encodeToString(salt)
                + "$" + B64.encodeToString(hash);
    }

    private static Parsed parse(String encoded) {
        if (encoded == null) {
            return null;
        }
        // $argon2id$v=19$m=65536,t=3,p=4$<sel>$<empreinte>
        String[] fields = encoded.split("\\$", -1);
        if (fields.length != 6 || !fields[0].isEmpty()
                || !ALGORITHM.equals(fields[1].toLowerCase(Locale.ROOT))
                || !("v=" + VERSION).equals(fields[2])) {
            return null;
        }
        String[] parameters = fields[3].split(",", -1);
        if (parameters.length != 3) {
            return null;
        }
        try {
            int memoryKib = parameter(parameters[0], "m=");
            int iterations = parameter(parameters[1], "t=");
            int parallelism = parameter(parameters[2], "p=");
            byte[] salt = B64_DECODER.decode(fields[4]);
            byte[] hash = B64_DECODER.decode(fields[5]);
            if (memoryKib < 8 || iterations < 1 || parallelism < 1
                    || salt.length == 0 || hash.length != HASH_BYTES) {
                return null;
            }
            return new Parsed(salt, hash, memoryKib, iterations, parallelism);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static int parameter(String field, String prefix) {
        if (!field.startsWith(prefix)) {
            throw new IllegalArgumentException("parametre Argon2 inattendu : " + field);
        }
        return Integer.parseInt(field.substring(prefix.length()));
    }

    private record Parsed(byte[] salt, byte[] hash, int memoryKib, int iterations, int parallelism) {
    }
}
