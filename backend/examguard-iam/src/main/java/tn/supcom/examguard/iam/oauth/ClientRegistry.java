package tn.supcom.examguard.iam.oauth;

import java.util.Optional;

/**
 * Acces en lecture aux clients enregistres.
 *
 * <p>Couture de remplacement, comme {@code UserRepository} : l'enregistrement dynamique
 * de clients (RFC 7591) ou une table PostgreSQL sont une seconde implementation de ce
 * seul contrat.
 */
public interface ClientRegistry {

    Optional<OAuthClient> findByClientId(String clientId);

    /** @return le nombre de clients connus. Journalise au demarrage. */
    int size();
}
