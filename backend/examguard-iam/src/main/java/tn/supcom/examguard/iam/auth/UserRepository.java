package tn.supcom.examguard.iam.auth;

import java.util.Optional;

/**
 * Acces en lecture a l'annuaire des comptes.
 *
 * <p>Cette interface est la couture par laquelle le stockage sera remplace. L'etape
 * suivante -- une table PostgreSQL derriere JPA -- est une seconde implementation de ce
 * seul contrat : {@link tn.supcom.examguard.iam.oauth.AuthorizeResource} et {@link TokenIssuer}
 * n'ont alors rien a changer.
 * C'est pour cela que l'interface existe des maintenant, alors qu'elle n'a qu'une
 * implementation.
 *
 * <p>Aucune methode d'ecriture : l'IAM authentifie, il ne cree pas de comptes. La
 * gestion des comptes releve du role {@code ADMINISTRATEUR} et d'une autre surface.
 */
public interface UserRepository {

    /**
     * @return le compte portant cet identifiant, ou vide s'il n'existe pas
     */
    Optional<UserAccount> findByUsername(String username);

    /** @return le nombre de comptes connus. Sert a journaliser l'etat au demarrage. */
    int size();
}
