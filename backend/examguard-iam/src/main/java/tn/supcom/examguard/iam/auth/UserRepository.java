package tn.supcom.examguard.iam.auth;

import tn.supcom.examguard.domain.TenantId;

import java.util.Locale;
import java.util.Optional;

/**
 * Acces en lecture a l'annuaire des comptes.
 *
 * <p>L'annuaire PostgreSQL et l'annuaire de demonstration partagent ce contrat.
 *
 * <p><b>La recherche prend le locataire, et il n'existe aucune variante sans lui.</b>
 * Un meme identifiant -- {@code alice} -- peut designer deux personnes differentes dans
 * deux etablissements. Une surcharge {@code findByUsername(String)} serait le raccourci
 * par lequel une authentification finirait par aboutir sur le compte d'un autre
 * etablissement ; ne pas l'offrir est le plus simple moyen qu'elle ne soit pas appelee.
 */
public interface UserRepository {

    /**
     * @param tenant   l'etablissement dans lequel chercher, jamais {@code null}
     * @param username l'identifiant de connexion
     * @return le compte, ou vide s'il n'existe pas <b>dans cet etablissement</b>
     */
    Optional<UserAccount> findByUsername(TenantId tenant, String username);

    /** @return le nombre de comptes connus, tous etablissements confondus. */
    int size();

    static String canonicalUsername(String username) {
        return username.trim().toLowerCase(Locale.ROOT);
    }

    /** Un annuaire configure ne peut pas repondre a la recherche. */
    final class Unavailable extends RuntimeException {
        Unavailable(Throwable cause) {
            super("Annuaire de comptes indisponible", cause);
        }
    }
}
