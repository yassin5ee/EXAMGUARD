package tn.supcom.examguard.api.security;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.UriInfo;
import tn.supcom.examguard.domain.TenantId;

import java.util.List;
import java.util.Optional;

/**
 * Resout l'etablissement d'une requete depuis son chemin.
 *
 * <p>Les routes metier sont prefixees {@code /t/{tenant}/...}. Ce segment est la
 * <b>seule</b> source du locataire cote API : ni un en-tete, ni un parametre de
 * requete, ni une revendication du jeton.
 *
 * <p><b>Pourquoi le chemin, et non le jeton.</b> C'est contre-intuitif au premier abord
 * -- le jeton est signe, le chemin ne l'est pas -- mais c'est precisement l'inverse qui
 * compte. Le locataire du chemin sert a construire le <em>pied attendu</em> du jeton. Si
 * l'appelant annonce un etablissement qui n'est pas celui pour lequel son jeton a ete
 * emis, la verification de signature echoue : le chemin n'a donc pas besoin d'etre
 * digne de confiance, il a besoin d'etre <em>declare</em>. Lire le locataire dans le
 * jeton aurait l'effet contraire : il n'y aurait plus rien a confronter, et l'isolation
 * redeviendrait une comparaison de champ qu'il faut penser a ecrire partout.
 *
 * <p>Un segment absent ou mal forme n'est pas une erreur de serveur : c'est une route
 * qui n'existe pas.
 */
final class RequestTenant {

    /** Nom du parametre de chemin, partage avec les annotations {@code @Path}. */
    static final String PATH_PARAMETER = "tenant";

    private RequestTenant() {
        throw new AssertionError("classe utilitaire, non instanciable");
    }

    /**
     * @return l'etablissement declare par le chemin, ou vide si le chemin n'en porte
     *         pas de bien forme
     */
    static Optional<TenantId> of(UriInfo uriInfo) {
        if (uriInfo == null) {
            return Optional.empty();
        }
        MultivaluedMap<String, String> parameters = uriInfo.getPathParameters();
        if (parameters == null) {
            return Optional.empty();
        }
        List<String> values = parameters.get(PATH_PARAMETER);
        // Un parametre repete est refuse plutot qu'arbitre : /t/supcom/../t/enit/ ne
        // doit pas se resoudre en silence sur l'un des deux.
        if (values == null || values.size() != 1) {
            return Optional.empty();
        }
        return TenantId.parse(values.getFirst());
    }
}
