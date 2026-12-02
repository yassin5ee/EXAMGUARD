package tn.supcom.examguard.domain;

import java.util.Set;

/**
 * Les quatre roles d'ExamGuard, sous forme de constantes de compilation.
 *
 * <p>{@code @RolesAllowed} n'accepte que des litteraux {@code String} : passer par ces
 * constantes rend une faute de frappe non compilable, alors qu'un litteral errone
 * produirait un endpoint silencieusement inaccessible, ou pire, mal protege.
 *
 * <p>Un compte ne porte qu'un seul role (ES-AUZ-03, separation des pouvoirs).
 */
public final class Roles {

    /** Cree une session d'examen, depose le sujet, valide la distribution. */
    public static final String ENSEIGNANT = "ENSEIGNANT";

    /** Telecharge son unique exemplaire, pendant la fenetre de distribution. */
    public static final String RESPONSABLE_EXAMEN = "RESPONSABLE_EXAMEN";

    /** Analyse un fichier divulgue et consulte les traces. Second facteur obligatoire. */
    public static final String AUDITEUR = "AUDITEUR";

    /** Gere les comptes et les roles. Aucun acces aux sujets ni a l'investigation. */
    public static final String ADMINISTRATEUR = "ADMINISTRATEUR";

    /**
     * Les quatre roles, pour valider une valeur venue de l'exterieur.
     *
     * <p>Un jeton dont la signature est valide peut neanmoins porter un role inconnu --
     * faute de frappe a la creation du compte, ou emetteur compromis. Le refus par
     * defaut veut qu'une telle valeur soit rejetee, et non traitee comme un role sans
     * privilege : la difference compte si un controle est un jour ecrit par exclusion.
     */
    private static final Set<String> ALL =
            Set.of(ENSEIGNANT, RESPONSABLE_EXAMEN, AUDITEUR, ADMINISTRATEUR);

    /** @return {@code true} si cette chaine est exactement l'un des quatre roles. */
    public static boolean isKnown(String role) {
        return role != null && ALL.contains(role);
    }

    /** @return les quatre roles, en lecture seule. */
    public static Set<String> all() {
        return ALL;
    }

    private Roles() {
        throw new AssertionError("classe de constantes, non instanciable");
    }
}
