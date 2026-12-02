package tn.supcom.examguard.api.security;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.examguard.crypto.PasetoV4Public;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.domain.TokenClaims;
import tn.supcom.examguard.domain.TokenPurpose;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Verification des jetons presentes a l'API.
 *
 * <p>La cle publique de l'IAM vient de la propriete systeme
 * {@code examguard.iam.public-key} (format brut PASETO, base64url). C'est une cle
 * publique : elle n'est pas un secret, et peut figurer dans la configuration en clair.
 *
 * <p><b>Pourquoi la configuration et non un appel a l'IAM.</b> L'API pourrait
 * interroger {@code /iam/oauth/paseto-key} au demarrage. Elle ne le fait pas : cela
 * introduirait une dependance de demarrage entre deux applications et, surtout, il
 * faudrait alors authentifier cette reponse -- sans quoi l'API accepterait la cle de
 * quiconque repond a la place de l'IAM, ce qui revient a accepter n'importe quel jeton.
 * Une cle posee en configuration est verifiable a l'oeil et ne depend de personne.
 * La rotation automatique viendra avec un jeu de cles signe et une periode de
 * chevauchement.
 *
 * <p><b>Fermeture par defaut.</b> Sans cle configuree, {@link #verify(String)} refuse
 * tout. Le defaut d'exploitation se traduit par un refus de service, jamais par une
 * acceptation : un verificateur qui laisse passer faute de cle serait pire qu'absent.
 */
@ApplicationScoped
public class TokenVerifier {

    /** Propriete systeme portant la cle publique de l'IAM. */
    public static final String PUBLIC_KEY_PROPERTY = "examguard.iam.public-key";

    private static final Logger LOGGER = Logger.getLogger(TokenVerifier.class.getName());

    private PublicKey verificationKey;

    @PostConstruct
    void initialise() {
        String configured = System.getProperty(PUBLIC_KEY_PROPERTY);
        if (configured == null || configured.isBlank()) {
            LOGGER.log(Level.SEVERE, () -> "Aucune cle de verification (" + PUBLIC_KEY_PROPERTY
                    + ") : tous les jetons seront refuses.");
            return;
        }
        try {
            verificationKey = PasetoV4Public.decodePublicKey(configured.trim());
            LOGGER.log(Level.INFO, "Cle de verification des jetons chargee.");
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            LOGGER.log(Level.SEVERE, e, () -> "Cle " + PUBLIC_KEY_PROPERTY
                    + " illisible : tous les jetons seront refuses.");
        }
    }

    /** Constructeur sans argument requis par CDI. */
    public TokenVerifier() {
    }

    /** Constructeur de test : injecte directement la cle, sans propriete systeme. */
    public TokenVerifier(PublicKey verificationKey) {
        this.verificationKey = verificationKey;
    }

    /** @return {@code true} si une cle est chargee et le verificateur operationnel. */
    public boolean isOperational() {
        return verificationKey != null;
    }

    /**
     * Verifie un jeton et rend ses revendications.
     *
     * <p>Quatre controles successifs, tous necessaires :
     * <ol>
     *   <li>le <b>pied</b> {@code eg.access.v1} prouve que c'est un jeton d'acces ;
     *   <li>la <b>signature</b> prouve l'origine ;
     *   <li>la relecture des revendications prouve la coherence du contenu ;
     *   <li>{@link TokenClaims#isAcceptableAt} prouve que le jeton est destine a cette
     *       API, a cet instant.
     * </ol>
     *
     * <p><b>Le premier controle est le plus recent, et le plus important.</b> L'IAM
     * signe trois sortes de jetons avec la meme cle : des codes d'autorisation, des
     * jetons d'acces, des jetons de rafraichissement. Sans le controle du pied, un code
     * d'autorisation presente en {@code Authorization: Bearer} passerait la verification
     * de signature et porterait un sujet et un role valides -- l'echange PKCE serait
     * entierement contourne. Le pied est compare en temps constant <em>avant</em> que la
     * moindre revendication ne soit lue.
     *
     * <p>Un jeton de rafraichissement echoue ici deux fois : sur son pied, puis sur son
     * destinataire ({@code examguard-iam} et non {@code examguard-api}).
     *
     * <p><b>Le cloisonnement entre etablissements passe par le meme controle.</b> Le
     * pied attendu est {@code eg.access.v1:<locataire>}, ou le locataire est celui
     * resolu depuis le chemin de la requete. Un jeton parfaitement valide emis pour
     * {@code supcom} et presente sur {@code /api/t/enit/...} echoue donc a la premiere
     * comparaison, en temps constant, sans qu'aucune revendication ne soit lue et sans
     * qu'aucun appelant n'ait a penser a comparer un champ d'etablissement. C'est ce qui
     * rend l'isolation structurelle plutot que conventionnelle.
     *
     * @param tenant l'etablissement resolu depuis le chemin, jamais {@code null}
     * @return vide pour toute raison de refus, sans distinction
     */
    public Optional<TokenClaims> verify(TenantId tenant, String token) {
        if (verificationKey == null || tenant == null) {
            return Optional.empty();
        }
        return PasetoV4Public.verify(verificationKey, token, TokenPurpose.ACCESS.footer(tenant))
                .flatMap(TokenClaims::fromJson)
                .filter(claims -> claims.isAcceptableAt(
                        Instant.now(), expectedIssuer(), expectedAudience()));
    }

    private static String expectedIssuer() {
        return "examguard-iam";
    }

    private static String expectedAudience() {
        return "examguard-api";
    }
}
