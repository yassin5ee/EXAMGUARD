package tn.supcom.examguard.iam.auth;

import tn.supcom.examguard.domain.TenantId;

import java.util.Optional;

/**
 * Acces en lecture a l'annuaire des comptes.
 *
 * <p>Couture de remplacement : une implementation JPA sur PostgreSQL se substitue a
 * {@link PropertiesUserRepository} sans que
 * {@link tn.supcom.examguard.iam.oauth.AuthorizeResource} et {@link TokenIssuer}
 * n'aient rien a changer. C'est pour cela que l'interface existe des maintenant, alors
 * qu'elle n'a qu'une seule implementation.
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

    /** @return le nombre de comptes connus, tous etablissements confondus. Journalise au demarrage. */
    int size();
}
