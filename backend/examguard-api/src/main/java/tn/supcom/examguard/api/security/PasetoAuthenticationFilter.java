package tn.supcom.examguard.api.security;

import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Context;
import jakarta.json.Json;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.ext.Provider;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.domain.TokenClaims;

import java.util.Optional;

/**
 * Etablit l'identite de l'appelant depuis l'en-tete {@code Authorization: Bearer}.
 *
 * <p>Joue en priorite {@link Priorities#AUTHENTICATION}, donc avant
 * {@link RolesAllowedFilter} qui decide ensuite de l'acces. Les deux etapes sont
 * distinctes a dessein : l'une dit <em>qui appelle</em>, l'autre dit <em>si cet
 * appelant a le droit</em>. Les melanger est la facon la plus sure d'obtenir un controle
 * d'acces qu'on ne sait plus relire.
 *
 * <p><b>Absence d'en-tete : pas une erreur.</b> La requete continue en anonyme, et c'est
 * le filtre d'autorisation qui tranchera -- une route {@code @PermitAll} comme
 * {@code /api/health} doit rester joignable sans jeton. En revanche un en-tete
 * <em>present mais invalide</em> est refuse immediatement : presenter un jeton faux est
 * une tentative, pas une omission.
 */
@Provider
@Priority(Priorities.AUTHENTICATION)
public class PasetoAuthenticationFilter implements ContainerRequestFilter {

    private static final String BEARER = "Bearer ";

    @Inject
    TokenVerifier verifier;

    @Context
    UriInfo uriInfo;

    @Override
    public void filter(ContainerRequestContext request) {
        String header = request.getHeaderString(HttpHeaders.AUTHORIZATION);
        if (header == null || header.isBlank()) {
            return;
        }
        if (!header.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            // Un autre schema (Basic, Digest) n'est pas accepte : un seul chemin
            // d'authentification, donc un seul a auditer.
            abort(request);
            return;
        }

        // L'etablissement declare par le chemin sert a construire le pied attendu. Sur
        // une route non cloisonnee (/api/health) il n'y en a pas : un jeton presente la
        // est refuse, parce qu'aucun pied ne peut etre attendu -- et une telle route est
        // @PermitAll, donc n'en demande pas.
        Optional<TenantId> tenant = RequestTenant.of(uriInfo);
        if (tenant.isEmpty()) {
            abort(request);
            return;
        }

        Optional<TokenClaims> claims =
                verifier.verify(tenant.get(), header.substring(BEARER.length()).trim());
        if (claims.isEmpty()) {
            abort(request);
            return;
        }
        request.setSecurityContext(
                new TokenSecurityContext(claims.get(), request.getSecurityContext().isSecure()));
    }

    /**
     * Refus uniforme.
     *
     * <p>Aucun indice sur la cause : signature invalide, jeton expire, destinataire
     * different, etablissement different, cle absente cote serveur -- une seule
     * reponse. Distinguer ces cas
     * renseignerait un attaquant sur l'etat du systeme (ES-ERR-01).
     */
    private static void abort(ContainerRequestContext request) {
        request.abortWith(Response.status(Response.Status.UNAUTHORIZED)
                .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer realm=\"ExamGuard\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .type(MediaType.APPLICATION_JSON)
                .entity(Json.createObjectBuilder().add("error", "UNAUTHORIZED").build())
                .build());
    }
}
