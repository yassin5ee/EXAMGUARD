package tn.supcom.examguard.iam.oauth;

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
 * @param clientId     identifiant public du client
 * @param redirectUris URI de redirection admises, en <b>comparaison exacte</b>
 */
public record OAuthClient(String clientId, Set<String> redirectUris) {

    public OAuthClient {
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
