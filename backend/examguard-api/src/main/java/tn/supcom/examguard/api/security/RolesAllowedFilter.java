package tn.supcom.examguard.api.security;

import jakarta.annotation.Priority;
import jakarta.json.Json;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

import java.lang.reflect.Method;

/**
 * Applique {@code @RolesAllowed}, {@code @DenyAll} et {@code @PermitAll}.
 *
 * <p><b>Pourquoi ce filtre existe alors que le conteneur sait le faire.</b> L'application
 * de ces annotations par le conteneur depend d'un parametre de deploiement
 * ({@code resteasy.role.based.security}), d'un domaine de securite correctement associe
 * et d'un {@code web.xml} coherent. Trois conditions exterieures au code, dont aucune
 * n'echoue bruyamment : si l'une manque, les annotations deviennent de la decoration et
 * les routes s'ouvrent, en silence. Appliquer la regle ici la rend independante de la
 * configuration du serveur, et testable sans conteneur.
 *
 * <p><b>Refus par defaut.</b> Une methode de ressource sans aucune des trois annotations
 * est <em>refusee</em>, et non laissee ouverte. C'est la meme lecture stricte que la
 * regle ArchUnit ES-AUZ-01, qui fait echouer la construction dans ce cas : la barriere
 * de construction et celle d'execution disent la meme chose, et l'une rattrape l'autre
 * si elle est contournee.
 *
 * <p>La regle elle-meme est dans {@link AccessDecision}, fonction pure et testee
 * hors conteneur. Ce filtre ne fait que traduire son issue en reponse HTTP.
 *
 * <p><b>Les annotations de classe sont volontairement ignorees</b>, comme dans la regle
 * ArchUnit. Jakarta Security autoriserait l'heritage depuis la classe ; l'admettre
 * ferait qu'une methode ajoutee plus tard dans une classe deja annotee heriterait d'une
 * protection que personne n'a relue pour elle.
 */
@Provider
@Priority(Priorities.AUTHORIZATION)
public class RolesAllowedFilter implements ContainerRequestFilter {

    @Context
    ResourceInfo resourceInfo;

    @Override
    public void filter(ContainerRequestContext request) {
        Method method = resourceInfo == null ? null : resourceInfo.getResourceMethod();
        switch (AccessDecision.forMethod(method, request.getSecurityContext())) {
            case ALLOW -> { }
            case UNAUTHENTICATED -> request.abortWith(
                    error(Response.Status.UNAUTHORIZED, "UNAUTHORIZED")
                            .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer realm=\"ExamGuard\"")
                            .build());
            // 403 : l'appelant est identifie mais n'a pas le droit, ou la route est
            // fermee a tous. Se reconnecter n'y changera rien, et la reponse ne dit pas
            // quel role aurait convenu.
            case FORBIDDEN -> request.abortWith(
                    error(Response.Status.FORBIDDEN, "FORBIDDEN").build());
        }
    }

    private static Response.ResponseBuilder error(Response.Status status, String code) {
        return Response.status(status)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .type(MediaType.APPLICATION_JSON)
                .entity(Json.createObjectBuilder().add("error", code).build());
    }
}
