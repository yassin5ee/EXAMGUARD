package tn.supcom.examguard.iam.oauth;

import tn.supcom.examguard.domain.TenantId;

import java.util.List;
import java.util.Set;

/**
 * Un client enregistre.
 *
 * <p>Les deux PWA du projet sont des <b>clients publics</b> : elles s'executent dans le
 * navigateur de l'utilisateur, ou aucun secret ne peut etre garde -- tout secret
 * embarque dans du JavaScript livre est lisible par qui ouvre les outils de
 * developpement. OAuth 2.1 impose donc PKCE a ces clients, et c'est ce que ce serveur
 * exige, sans exception et sans possibilite de desactivation.
 *
 * <p><b>Un client appartient a exactement un etablissement.</b> C'est ce qui rend la
 * resolution du locataire non ambigue sur les routes OAuth : {@code client_id} est un
 * parametre obligatoire des deux etapes, donc le serveur connait toujours le locataire
 * sans avoir besoin d'un parametre supplementaire que le client pourrait falsifier.
 * Concretement chaque etablissement enregistre ses propres clients, avec ses propres
 * URI de redirection -- ce qui correspond de toute facon au deploiement reel, chaque
 * etablissement servant sa propre PWA.
 *
 * @param tenant       etablissement auquel ce client appartient
 * @param clientId     identifiant public du client
 * @param redirectUris URI de redirection admises, en <b>comparaison exacte</b>
 */
public record OAuthClient(TenantId tenant, String clientId, Set<String> redirectUris) {

    public OAuthClient {
        if (tenant == null) {
            throw new IllegalArgumentException("le locataire est obligatoire");
        }
        if (clientId == null || clientId.isBlank()) {
            throw new IllegalArgumentException("client_id obligatoire");
        }
        if (redirectUris == null || redirectUris.isEmpty()) {
            throw new IllegalArgumentException("au moins une redirect_uri est obligatoire");
        }
        redirectUris = Set.copyOf(redirectUris);
    }

    /**
     * Compare l'URI demandee aux URI enregistrees, <b>caractere par caractere</b>.
     *
     * <p>OAuth 2.1 impose cette comparaison exacte et retire la correspondance par
     * prefixe qu'autorisait OAuth 2.0. La raison est l'attaque par redirection ouverte :
     * si {@code https://app.example/cb} autorisait tout ce qui commence par lui, alors
     * {@code https://app.example/cb.attaquant.test},
     * {@code https://app.example/cb/../../ailleurs} ou
     * {@code https://app.example/cb?next=//attaquant.test} passeraient le controle -- et
     * le code d'autorisation partirait chez l'attaquant.
     *
     * <p>Aucun joker, aucune normalisation, aucune tolerance sur la barre finale : une
     * URI de redirection s'enregistre telle qu'elle sera employee.
     */
    public boolean allows(String redirectUri) {
        return redirectUri != null && redirectUris.contains(redirectUri);
    }

    /** @return les URI enregistrees, dans un ordre stable, pour les diagnostics. */
    public List<String> sortedRedirectUris() {
        return redirectUris.stream().sorted().toList();
    }
}
