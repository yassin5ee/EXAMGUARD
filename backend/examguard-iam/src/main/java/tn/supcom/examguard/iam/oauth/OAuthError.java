package tn.supcom.examguard.iam.oauth;

/**
 * Codes d'erreur OAuth, tels que les nomment les RFC.
 *
 * <p>Ces chaines sont normalisees : un client conforme les reconnait sans connaitre ce
 * serveur. Les inventer -- {@code "BAD_REQUEST"}, {@code "ERREUR_CLIENT"} -- rendrait
 * le serveur inutilisable par toute bibliotheque OAuth existante.
 *
 * <p>Deux familles, et la distinction compte beaucoup :
 * <ul>
 *   <li>celles de l'<b>etape d'autorisation</b> (RFC 6749, section 4.1.2.1) reviennent
 *       au client <em>par la redirection</em>, avec le {@code state} ;
 *   <li>celles de l'<b>etape d'echange</b> (section 5.2) sont un corps JSON et un code
 *       de statut HTTP.
 * </ul>
 *
 * <p>Mais une erreur d'autorisation ne part en redirection que si {@code client_id} et
 * {@code redirect_uri} ont d'abord ete valides. Sinon on ne redirige <b>pas</b> : ce
 * serait une redirection ouverte, utilisable pour envoyer une victime n'importe ou
 * depuis un domaine de confiance. Dans ce cas l'erreur s'affiche sur place.
 */
public enum OAuthError {

    /** Parametre absent, repete, ou mal forme. */
    INVALID_REQUEST("invalid_request", 400),

    /** Client inconnu, ou authentification du client en echec. */
    INVALID_CLIENT("invalid_client", 401),

    /** Code, verifieur PKCE ou jeton de rafraichissement invalide, expire, ou deja utilise. */
    INVALID_GRANT("invalid_grant", 400),

    /** {@code grant_type} non pris en charge par ce serveur. */
    UNSUPPORTED_GRANT_TYPE("unsupported_grant_type", 400),

    /** {@code response_type} non pris en charge. */
    UNSUPPORTED_RESPONSE_TYPE("unsupported_response_type", 400),

    /** L'utilisateur a refuse, ou n'a pas pu s'authentifier. */
    ACCESS_DENIED("access_denied", 403),

    /** Panne du serveur. Aucun detail n'accompagne ce code. */
    SERVER_ERROR("server_error", 500);

    private final String code;
    private final int status;

    OAuthError(String code, int status) {
        this.code = code;
        this.status = status;
    }

    /** @return le code tel qu'il figure dans la reponse. */
    public String code() {
        return code;
    }

    /** @return le statut HTTP associe a l'etape d'echange. */
    public int status() {
        return status;
    }
}
