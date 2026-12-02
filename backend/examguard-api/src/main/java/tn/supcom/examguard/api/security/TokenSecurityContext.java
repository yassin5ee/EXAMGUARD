package tn.supcom.examguard.api.security;

import jakarta.ws.rs.core.SecurityContext;
import tn.supcom.examguard.domain.TokenClaims;

import java.security.Principal;

/**
 * {@link SecurityContext} construit depuis un jeton verifie.
 *
 * <p>C'est l'objet que lisent ensuite {@code @RolesAllowed} et tout code metier qui
 * demande {@code security.getUserPrincipal().getName()}.
 *
 * <p>{@link #isUserInRole(String)} compare a l'unique role du jeton, et le compare en
 * entier : pas de prefixe, pas de hierarchie, pas de joker. Un role n'en implique aucun
 * autre -- ES-AUZ-03, separation des pouvoirs. Un {@code ADMINISTRATEUR} n'est donc pas
 * un {@code ENSEIGNANT} qui peut en plus gerer les comptes : il ne peut pas deposer de
 * sujet du tout.
 */
public final class TokenSecurityContext implements SecurityContext {

    private final TokenClaims claims;
    private final boolean secure;

    public TokenSecurityContext(TokenClaims claims, boolean secure) {
        this.claims = claims;
        this.secure = secure;
    }

    /** @return les revendications du jeton qui a etabli cette identite. */
    public TokenClaims claims() {
        return claims;
    }

    @Override
    public Principal getUserPrincipal() {
        return claims::subject;
    }

    @Override
    public boolean isUserInRole(String role) {
        return role != null && role.equals(claims.role());
    }

    @Override
    public boolean isSecure() {
        return secure;
    }

    @Override
    public String getAuthenticationScheme() {
        // Le schema annonce correspond a l'en-tete reellement exige.
        return "Bearer";
    }
}
