package tn.supcom.examguard.domain;

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Identifiant d'un etablissement locataire.
 *
 * <p>ExamGuard sert plusieurs etablissements sur une meme instance. Ce type est la cle
 * de leur cloisonnement : il apparait dans le chemin des routes de l'API
 * ({@code /api/t/{tenant}/...}), dans le pied des jetons PASETO, dans le registre des
 * clients OAuth, dans l'annuaire des comptes et dans les cles du magasin d'exemplaires.
 *
 * <p><b>Pourquoi un type, et non une {@code String}.</b> Une chaine se confond avec un
 * nom d'utilisateur, un identifiant de client ou un role -- tous des chaines eux aussi.
 * Le compilateur ne dirait rien d'un appel ou deux arguments auraient ete inverses, et
 * cette inversion-la est une fuite entre locataires. Avec un type distinct, l'erreur ne
 * compile pas.
 *
 * <p><b>Forme volontairement etroite.</b> Minuscules, chiffres et traits d'union, en
 * commencant par une lettre ou un chiffre. Cette valeur est ecrite dans un chemin
 * d'URL et dans le pied d'un jeton : l'autoriser a contenir une barre oblique, un point,
 * un pourcent ou deux-points ouvrirait la porte a de la confusion de chemin
 * ({@code ../}), a de l'ambiguite d'encodage, ou a une collision avec le separateur du
 * pied lui-meme. Mieux vaut refuser a l'enregistrement qu'echapper partout ensuite.
 *
 * <p>La comparaison est exacte : {@code SUPCOM} n'est pas {@code supcom}. La
 * normalisation est faite une fois, a la construction, par {@link #of(String)}.
 */
public record TenantId(String value) implements Comparable<TenantId> {

    /** Longueur maximale, assez large pour un nom d'etablissement lisible. */
    public static final int MAX_LENGTH = 32;

    /**
     * Forme admise.
     *
     * <p>Le premier caractere est alphanumerique, pour qu'un identifiant ne puisse pas
     * commencer par un trait d'union -- une valeur comme {@code -v} finirait un jour
     * interpretee comme une option par un script.
     */
    private static final Pattern FORM = Pattern.compile("[a-z0-9][a-z0-9-]{1,31}");

    /**
     * Separateur entre l'objectif et le locataire dans le pied d'un jeton.
     *
     * <p>Deux-points, et c'est pour cela qu'il est exclu de {@link #FORM} : si un
     * identifiant pouvait en contenir, {@code eg.access.v1:a:b} serait ambigu.
     */
    public static final char FOOTER_SEPARATOR = ':';

    public TenantId {
        if (value == null || !FORM.matcher(value).matches()) {
            throw new IllegalArgumentException(
                    "identifiant de locataire invalide : attendu 2 a " + MAX_LENGTH
                            + " caracteres [a-z0-9-], commencant par [a-z0-9]");
        }
    }

    /**
     * Normalise puis valide.
     *
     * <p>A employer pour toute valeur venant d'un fichier de configuration, ou la casse
     * et les espaces sont des fautes de frappe courantes et sans consequence voulue.
     *
     * @throws IllegalArgumentException si la valeur ne respecte pas la forme
     */
    public static TenantId of(String raw) {
        return new TenantId(raw == null ? null : raw.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * Normalise puis valide, sans exception.
     *
     * <p>A employer pour toute valeur venant d'une <b>requete</b> : un segment de
     * chemin inconnu est un refus ordinaire, pas une panne. Une exception y deviendrait
     * un 500 la ou un 404 est attendu.
     */
    public static Optional<TenantId> parse(String raw) {
        try {
            return Optional.of(of(raw));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** @return {@code true} si cette chaine est un identifiant bien forme. */
    public static boolean isWellFormed(String raw) {
        return raw != null && FORM.matcher(raw).matches();
    }

    @Override
    public int compareTo(TenantId other) {
        return value.compareTo(other.value);
    }

    @Override
    public String toString() {
        return value;
    }
}
