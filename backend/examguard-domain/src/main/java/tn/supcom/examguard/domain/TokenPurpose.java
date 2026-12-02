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
    private final byte[] footer;

    TokenPurpose(String label) {
        this.label = label;
        this.footer = label.getBytes(StandardCharsets.UTF_8);
    }

    /** @return le pied a passer a la signature et a la verification. */
    public byte[] footer() {
        // Copie defensive : un appelant ne doit pas pouvoir alterer la constante.
        return footer.clone();
    }

    /** @return l'etiquette telle qu'elle figure dans le jeton. */
    public String label() {
        return label;
    }
}
