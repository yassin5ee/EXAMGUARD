package tn.supcom.examguard.domain;

import java.nio.charset.StandardCharsets;

/**
 * Objectif d'un jeton, porte par son pied PASETO.
 *
 * <p><b>C'est le controle de securite central de ce serveur d'autorisation.</b> Trois
 * sortes de jetons circulent -- un code d'autorisation, un jeton d'acces, un jeton de
 * rafraichissement -- tous signes par la meme cle Ed25519. Sans separation, ils
 * seraient interchangeables, et c'est une confusion exploitable :
 *
 * <ul>
 *   <li>un code d'autorisation presente a l'API comme {@code Authorization: Bearer}
 *       passerait la verification de signature et porterait un sujet et un role
 *       valides -- l'etape d'echange contre un jeton d'acces, donc la verification
 *       PKCE, serait entierement contournee ;
 *   <li>un jeton de rafraichissement, de duree de vie beaucoup plus longue, servirait
 *       de jeton d'acces et annulerait l'interet d'un acces court.
 * </ul>
 *
 * <p>La separation passe par le <b>pied</b> du jeton, et non par une revendication de
 * la charge utile. Deux raisons. D'abord
 * {@code PasetoV4Public.verify(cle, jeton, piedAttendu)} compare le pied en temps
 * constant <em>avant</em> de rendre la charge utile : un jeton du mauvais type est
 * refuse sans qu'une seule revendication ne soit lue. Ensuite le pied entre dans la
 * Pre-Authentication Encoding, donc dans la signature : il n'est pas davantage
 * modifiable que la charge utile.
 *
 * <p>Le suffixe de version permet de faire tourner un format sans ambiguite : des
 * jetons {@code v1} et {@code v2} ne se confondent jamais.
 *
 * <p><b>Le pied porte aussi le locataire</b>, apres un deux-points :
 * {@code eg.access.v1:supcom}. C'est ce qui rend le cloisonnement entre etablissements
 * structurel et non conventionnel. Un jeton emis pour {@code supcom} et presente sur
 * {@code /api/t/enit/...} est refuse par la meme comparaison en temps constant qui
 * refuse un code presente comme jeton d'acces -- avant qu'une seule revendication ne
 * soit lue, et sans qu'aucun appelant n'ait a penser a comparer un champ.
 *
 * <p>Le locataire ne figure <b>que</b> la, et pas aussi dans la charge utile. Le porter
 * aux deux endroits creerait un etat incoherent possible -- un pied disant
 * {@code supcom} et une revendication disant {@code enit} -- dont l'arbitrage
 * dependrait de l'ordre de lecture du code. Une seule source de verite, et c'est celle
 * qui est verifiee avant tout le reste.
 */
public enum TokenPurpose {

    /**
     * Code d'autorisation : resultat de l'etape {@code /oauth/authorize}, echangeable
     * une fois contre un jeton d'acces sur {@code /oauth/token}. Duree de vie de
     * l'ordre d'une minute.
     */
    AUTHORIZATION_CODE("eg.code.v1"),

    /** Jeton d'acces : le seul que l'API accepte. */
    ACCESS("eg.access.v1"),

    /** Jeton de rafraichissement : echangeable contre un nouveau couple acces/rafraichissement. */
    REFRESH("eg.refresh.v1");

    private final String label;

    TokenPurpose(String label) {
        this.label = label;
    }

    /**
     * Le pied a passer a la signature et a la verification, pour ce locataire.
     *
     * <p>Il n'existe <b>pas</b> de variante sans locataire. Tout jeton de ce systeme
     * appartient a un etablissement, et une surcharge sans argument serait le raccourci
     * par lequel un appel finirait par emettre un jeton non cloisonne.
     */
    public byte[] footer(TenantId tenant) {
        if (tenant == null) {
            throw new IllegalArgumentException("le locataire est obligatoire dans le pied");
        }
        return (label + TenantId.FOOTER_SEPARATOR + tenant.value())
                .getBytes(StandardCharsets.UTF_8);
    }

    /** @return le pied sous sa forme lisible, pour les journaux et les messages d'erreur. */
    public String footerLabel(TenantId tenant) {
        return label + TenantId.FOOTER_SEPARATOR + tenant.value();
    }

    /** @return l'etiquette de l'objectif seul, sans locataire. */
    public String label() {
        return label;
    }
}
