package tn.supcom.examguard.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * Proof Key for Code Exchange (RFC 7636), methode {@code S256} exclusivement.
 *
 * <p><b>Le probleme que PKCE resout.</b> Dans le flot a code d'autorisation, le code
 * revient au client par une redirection du navigateur. Il traverse donc des endroits
 * ou il peut fuiter : l'historique, les journaux d'un serveur intermediaire, l'en-tete
 * {@code Referer}, ou -- sur mobile -- une application tierce qui a enregistre le meme
 * schema d'URL. Un client public n'a pas de secret pour se defendre : il est installe
 * chez l'utilisateur, tout secret qu'on y placerait serait extractible.
 *
 * <p><b>La parade.</b> Le client tire un secret <em>par transaction</em>, le
 * {@code code_verifier}, et n'envoie a l'etape d'autorisation que son empreinte, le
 * {@code code_challenge}. Le serveur lie le code a cette empreinte. Lors de l'echange,
 * le client doit produire le verifieur. Quiconque intercepte le code sans avoir le
 * verifieur ne peut rien en faire -- et le verifieur, lui, n'a jamais traverse le
 * navigateur.
 *
 * <p><b>{@code S256} uniquement, jamais {@code plain}.</b> OAuth 2.1 retire
 * {@code plain}, ou le defi <em>est</em> le verifieur : l'intercepter revient a
 * intercepter le secret, et la protection disparait. Cette classe n'implemente donc
 * que {@code S256} et refuse toute autre methode -- y compris lorsque le client la
 * demande explicitement, un client ne devant jamais pouvoir negocier a la baisse la
 * securite du serveur.
 */
public final class Pkce {

    /** La seule methode admise. */
    public static final String METHOD_S256 = "S256";

    /** Longueur minimale d'un verifieur (RFC 7636, section 4.1). */
    public static final int MIN_VERIFIER_LENGTH = 43;

    /** Longueur maximale d'un verifieur. */
    public static final int MAX_VERIFIER_LENGTH = 128;

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private Pkce() {
        throw new AssertionError("classe utilitaire, non instanciable");
    }

    /**
     * @return {@code true} si cette chaine est un {@code code_verifier} bien forme :
     *         43 a 128 caracteres de l'ensemble non reserve {@code [A-Za-z0-9-._~]}
     */
    public static boolean isWellFormedVerifier(String verifier) {
        if (verifier == null || verifier.length() < MIN_VERIFIER_LENGTH
                || verifier.length() > MAX_VERIFIER_LENGTH) {
            return false;
        }
        for (int i = 0; i < verifier.length(); i++) {
            if (!isUnreserved(verifier.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * @return {@code true} si cette chaine a la forme d'un {@code code_challenge} S256 :
     *         43 caracteres de base64url sans remplissage, soit 32 octets
     */
    public static boolean isWellFormedChallenge(String challenge) {
        if (challenge == null || challenge.length() != 43) {
            return false;
        }
        for (int i = 0; i < challenge.length(); i++) {
            char c = challenge.charAt(i);
            if ((c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9')
                    && c != '-' && c != '_') {
                return false;
            }
        }
        return true;
    }

    /**
     * Calcule le defi correspondant a un verifieur :
     * {@code BASE64URL(SHA-256(ASCII(verifier)))}, sans remplissage.
     *
     * <p>Implementation de reference du calcul attendu du client, et moitie serveur de
     * la verification.
     */
    public static String challengeFor(String verifier) {
        if (!isWellFormedVerifier(verifier)) {
            throw new IllegalArgumentException(
                    "code_verifier : 43 a 128 caracteres de [A-Za-z0-9-._~]");
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return B64.encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible", e);
        }
    }

    /**
     * Verifie un verifieur contre le defi auquel le code est lie.
     *
     * <p>La comparaison passe par {@link MessageDigest#isEqual}. Un {@code equals} de
     * chaine s'arrete au premier caractere different, et ce temps de reponse laisse
     * reconstruire le defi caractere par caractere.
     *
     * @return {@code false} pour toute entree mal formee, et sans exception : l'appelant
     *         traite ce cas comme un echec d'autorisation ordinaire
     */
    public static boolean verify(String verifier, String expectedChallenge) {
        if (!isWellFormedVerifier(verifier) || !isWellFormedChallenge(expectedChallenge)) {
            return false;
        }
        byte[] computed = challengeFor(verifier).getBytes(StandardCharsets.US_ASCII);
        byte[] expected = expectedChallenge.getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(computed, expected);
    }

    /** @return {@code true} si la methode annoncee par le client est admise. */
    public static boolean isSupportedMethod(String method) {
        // Comparaison exacte : "s256" en minuscules n'est pas S256. RFC 7636 fixe la
        // casse, et accepter une variante ouvrirait la porte a d'autres laxismes.
        return METHOD_S256.equals(method);
    }

    private static boolean isUnreserved(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_' || c == '~';
    }
}
