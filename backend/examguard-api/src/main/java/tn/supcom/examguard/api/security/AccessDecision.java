package tn.supcom.examguard.api.security;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.core.SecurityContext;

import java.lang.reflect.Method;

/**
 * La decision d'acces, isolee de tout ce qui l'entoure.
 *
 * <p>C'est une fonction pure : une methode de ressource et une identite entrent, une
 * des trois issues sort. Aucune construction de reponse HTTP, aucun contexte de
 * requete, aucune injection. {@link RolesAllowedFilter} se contente de traduire
 * l'issue en code de statut.
 *
 * <p>Ce decoupage n'est pas une coquetterie : il rend la regle de controle d'acces
 * verifiable par un test unitaire ordinaire, contre les <em>vraies</em> annotations des
 * <em>vraies</em> ressources, sans demarrer de serveur. Une regle de securite qu'on ne
 * peut pas tester hors conteneur n'est testee qu'au deploiement, c'est-a-dire trop tard.
 */
public enum AccessDecision {

    /** L'appelant a le droit. */
    ALLOW,

    /** 401 : personne n'est identifie, et se connecter peut changer l'issue. */
    UNAUTHENTICATED,

    /** 403 : l'issue ne depend plus de l'identite -- droit absent, ou route fermee. */
    FORBIDDEN;

    /**
     * Applique la regle.
     *
     * <p>Ordre des controles, et il compte :
     * <ol>
     *   <li>{@code @DenyAll} ferme la route pour tout le monde, identifie ou non ;
     *   <li>{@code @PermitAll} l'ouvre a tous ;
     *   <li>{@code @RolesAllowed} exige une identite, puis le role ;
     *   <li><b>aucune annotation : refus.</b>
     * </ol>
     *
     * <p>Le dernier point est la regle du refus par defaut. Il double, a l'execution, ce
     * que la regle ArchUnit ES-AUZ-01 impose a la construction : une methode de
     * ressource sans declaration explicite fait echouer le build, et si elle y echappe,
     * elle est fermee a l'execution. Deux barrieres independantes pour le meme oubli.
     *
     * <p>Les annotations portees par la <em>classe</em> ne sont pas consultees, la encore
     * comme dans la regle ArchUnit. Jakarta Security les admettrait ; les admettre ici
     * voudrait dire qu'une methode ajoutee dans une classe deja annotee herite d'une
     * protection que personne n'a relue pour elle.
     *
     * @param method   la methode de ressource retenue par le routage
     * @param security l'identite etablie, ou {@code null} / sans principal si anonyme
     */
    public static AccessDecision forMethod(Method method, SecurityContext security) {
        if (method == null) {
            // Aucune methode retenue : rien de notre code n'est invoque.
            return ALLOW;
        }
        if (method.isAnnotationPresent(DenyAll.class)) {
            return FORBIDDEN;
        }
        if (method.isAnnotationPresent(PermitAll.class)) {
            return ALLOW;
        }

        RolesAllowed allowed = method.getAnnotation(RolesAllowed.class);
        if (allowed == null || allowed.value().length == 0) {
            // Refus par defaut. Un @RolesAllowed() vide est traite comme une absence :
            // il n'autorise personne, il ne doit donc pas autoriser tout le monde.
            return FORBIDDEN;
        }
        if (security == null || security.getUserPrincipal() == null) {
            return UNAUTHENTICATED;
        }
        for (String role : allowed.value()) {
            if (security.isUserInRole(role)) {
                return ALLOW;
            }
        }
        return FORBIDDEN;
    }
}
