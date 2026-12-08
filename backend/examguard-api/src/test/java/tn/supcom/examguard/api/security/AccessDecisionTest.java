package tn.supcom.examguard.api.security;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.core.SecurityContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.supcom.examguard.api.copies.ExamCopyResource;
import tn.supcom.examguard.api.health.HealthResource;
import tn.supcom.examguard.domain.Roles;

import java.lang.reflect.Method;
import java.security.Principal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * Verifie le controle d'acces contre les <b>vraies</b> annotations des <b>vraies</b>
 * ressources, hors conteneur.
 *
 * <p>C'est le test qui repond a « vos {@code @RolesAllowed} ne sont pas appliquees » :
 * la matrice des droits y est enoncee role par role et route par route, et une
 * annotation modifiee par megarde fait echouer la construction.
 */
class AccessDecisionTest {

    /** Identite minimale : un nom et un unique role, comme le porte un jeton. */
    private static SecurityContext as(String role) {
        return new SecurityContext() {
            @Override
            public Principal getUserPrincipal() {
                return () -> "utilisateur-de-test";
            }

            @Override
            public boolean isUserInRole(String candidate) {
                return role.equals(candidate);
            }

            @Override
            public boolean isSecure() {
                return true;
            }

            @Override
            public String getAuthenticationScheme() {
                return "Bearer";
            }
        };
    }

    private static final SecurityContext ANONYMOUS = null;

    private static Method method(Class<?> type, String name) {
        for (Method candidate : type.getDeclaredMethods()) {
            if (candidate.getName().equals(name)) {
                return candidate;
            }
        }
        throw new AssertionError("methode absente : " + type.getSimpleName() + "." + name);
    }

    @Test
    @DisplayName("matrice des droits : chaque route n'admet que son role")
    void roleMatrix() {
        record Route(String method, String role) { }
        Route[] routes = {
                new Route("issue", Roles.ENSEIGNANT),
                new Route("listMyCopies", Roles.RESPONSABLE_EXAMEN),
                new Route("download", Roles.RESPONSABLE_EXAMEN),
                new Route("verify", Roles.AUDITEUR),
                new Route("identify", Roles.AUDITEUR),
                new Route("identifyExam", Roles.AUDITEUR),
                new Route("identifyBanner", Roles.AUDITEUR),
                new Route("verifySeal", Roles.AUDITEUR),
                new Route("verifySealPng", Roles.AUDITEUR),
        };

        for (Route route : routes) {
            Method target = method(ExamCopyResource.class, route.method());
            assertEquals(AccessDecision.ALLOW, AccessDecision.forMethod(target, as(route.role())),
                    route.method() + " doit etre ouverte a " + route.role());

            // Tous les autres roles, y compris ADMINISTRATEUR, sont refuses.
            for (String other : Roles.all()) {
                if (!other.equals(route.role())) {
                    assertEquals(AccessDecision.FORBIDDEN,
                            AccessDecision.forMethod(target, as(other)),
                            route.method() + " ne doit pas etre ouverte a " + other);
                }
            }
            assertEquals(AccessDecision.UNAUTHENTICATED,
                    AccessDecision.forMethod(target, ANONYMOUS),
                    route.method() + " sans jeton doit repondre 401, pas 403");
        }
    }

    @Test
    @DisplayName("ADMINISTRATEUR n'herite d'aucun droit metier")
    void administratorIsNotASuperUser() {
        // ES-AUZ-03, separation des pouvoirs : gerer les comptes n'ouvre ni les sujets
        // ni l'investigation. Un role n'en implique aucun autre.
        for (String name : new String[]{"issue", "download", "verify", "identify"}) {
            assertEquals(AccessDecision.FORBIDDEN, AccessDecision.forMethod(
                    method(ExamCopyResource.class, name), as(Roles.ADMINISTRATEUR)));
        }
    }

    @Test
    @DisplayName("la sonde de disponibilite reste ouverte sans jeton")
    void healthIsPublicOnPurpose() {
        Method liveness = method(HealthResource.class, "liveness");
        assertEquals(AccessDecision.ALLOW, AccessDecision.forMethod(liveness, ANONYMOUS));
        assertEquals(AccessDecision.ALLOW, AccessDecision.forMethod(liveness, as(Roles.AUDITEUR)));
    }

    @Test
    @DisplayName("refus par defaut : une methode sans annotation est fermee")
    void unannotatedMethodIsClosed() {
        // Le scenario que la regle existe pour attraper : un endpoint ajoute sans
        // declaration. ArchUnit fait echouer la construction ; si la barriere est
        // contournee, celle-ci ferme la route a l'execution.
        Method unannotated = method(Fixtures.class, "sansAnnotation");
        assertEquals(AccessDecision.FORBIDDEN, AccessDecision.forMethod(unannotated, ANONYMOUS));
        for (String role : Roles.all()) {
            assertEquals(AccessDecision.FORBIDDEN, AccessDecision.forMethod(unannotated, as(role)),
                    "aucune annotation ne doit valoir aucun acces, meme pour " + role);
        }
    }

    @Test
    @DisplayName("@DenyAll ferme la route pour tout le monde, identifie ou non")
    void denyAllClosesForEveryone() {
        Method denied = method(Fixtures.class, "refusee");
        assertEquals(AccessDecision.FORBIDDEN, AccessDecision.forMethod(denied, ANONYMOUS));
        for (String role : Roles.all()) {
            assertEquals(AccessDecision.FORBIDDEN, AccessDecision.forMethod(denied, as(role)));
        }
    }

    @Test
    @DisplayName("un @RolesAllowed vide n'autorise personne")
    void emptyRolesAllowedAllowsNobody() {
        // Piege classique : une liste vide lue comme « pas de contrainte ».
        Method empty = method(Fixtures.class, "rolesVides");
        assertEquals(AccessDecision.FORBIDDEN, AccessDecision.forMethod(empty, ANONYMOUS));
        for (String role : Roles.all()) {
            assertEquals(AccessDecision.FORBIDDEN, AccessDecision.forMethod(empty, as(role)));
        }
    }

    @Test
    @DisplayName("une annotation portee par la classe ne protege pas ses methodes")
    void classLevelAnnotationIsIgnored() {
        // Meme lecture stricte que la regle ArchUnit : sans quoi une methode ajoutee
        // plus tard dans une classe annotee heriterait d'une protection non relue.
        Method inherited = method(Fixtures.AnnotatedClass.class, "heritee");
        assertEquals(AccessDecision.FORBIDDEN,
                AccessDecision.forMethod(inherited, as(Roles.ENSEIGNANT)));
    }

    @Test
    @DisplayName("sans methode de ressource retenue, rien de notre code n'est invoque")
    void noResourceMethodMeansNothingToProtect() {
        assertSame(AccessDecision.ALLOW, AccessDecision.forMethod(null, ANONYMOUS));
    }

    /** Cas limites qui n'ont pas leur place dans une ressource reelle. */
    @SuppressWarnings("unused")
    static final class Fixtures {

        // Volontairement sans @GET ni @POST : invisible a la regle ArchUnit, qui ne
        // selectionne que les methodes portant une annotation de methode HTTP.
        void sansAnnotation() { }

        @DenyAll
        void refusee() { }

        @RolesAllowed({})
        void rolesVides() { }

        @PermitAll
        void ouverte() { }

        @RolesAllowed(Roles.ENSEIGNANT)
        static final class AnnotatedClass {
            void heritee() { }
        }
    }
}
