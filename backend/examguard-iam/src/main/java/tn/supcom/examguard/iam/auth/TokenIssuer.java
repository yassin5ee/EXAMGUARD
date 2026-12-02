package tn.supcom.examguard.iam.auth;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.examguard.crypto.Ed25519Keys;
import tn.supcom.examguard.crypto.PasetoV4Public;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.domain.TokenClaims;
import tn.supcom.examguard.domain.TokenPurpose;
import tn.supcom.examguard.iam.oauth.AuthorizationCode;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Detenteur de l'unique cle de signature, et fabrique des trois sortes de jetons.
 *
 * <p>Une seule cle Ed25519 signe tout : codes d'autorisation, jetons d'acces, jetons de
 * rafraichissement. Ce qui les distingue est leur <b>pied</b> ({@link TokenPurpose}),
 * verifie avant toute lecture de revendication -- un code presente comme jeton d'acces
 * est refuse sans que sa charge utile ne soit meme analysee.
 *
 * <p>La cle privee vient de {@code examguard.iam.signing-key} (PKCS#8 en base64). En
 * son absence une paire est tiree au demarrage et la cle publique est journalisee : le
 * developpement reste praticable sans configuration, mais chaque redemarrage invalide
 * les jetons precedents -- ce qui se voit, au lieu de passer pour une panne
 * intermittente. En production la cle doit etre configuree, sans quoi deux instances
 * delivrent des jetons que l'autre refuse.
 *
 * <p>Etape suivante du durcissement : un {@code credential-store} Elytron (ES-CRY-03),
 * la propriete systeme restant lisible dans la table des processus.
 */
@ApplicationScoped
public class TokenIssuer {

    /** Propriete systeme portant la cle privee PKCS#8 en base64. */
    public static final String SIGNING_KEY_PROPERTY = "examguard.iam.signing-key";

    /** Propriete systeme portant la duree de vie d'un jeton d'acces, en secondes. */
    public static final String LIFETIME_PROPERTY = "examguard.iam.token-lifetime-seconds";

    /** Emetteur annonce dans {@code iss}. */
    public static final String ISSUER = "examguard-iam";

    /** Destinataire d'un jeton d'acces : l'API metier. */
    public static final String ACCESS_AUDIENCE = "examguard-api";

    /**
     * Destinataire d'un jeton de rafraichissement : <b>l'IAM lui-meme</b>.
     *
     * <p>Un jeton de rafraichissement ne se presente qu'a {@code /oauth/token}, jamais a
     * l'API. Lui donner l'IAM pour destinataire fait que l'API le refuse sur le
     * controle d'audience, en plus de le refuser sur son pied : deux barrieres
     * independantes contre la meme confusion.
     */
    public static final String REFRESH_AUDIENCE = ISSUER;

    /**
     * Duree de vie par defaut d'un jeton d'acces : quinze minutes.
     *
     * <p>Court volontairement. Il n'y a pas de registre de revocation, donc la seule
     * borne sur un jeton vole est son expiration.
     */
    public static final Duration DEFAULT_ACCESS_LIFETIME = Duration.ofMinutes(15);

    /**
     * Duree de vie d'un jeton de rafraichissement : huit heures.
     *
     * <p>L'ordre de grandeur d'une session de travail. Il est renouvele a chaque usage
     * (rotation), ce qui borne la duree pendant laquelle un jeton derobe reste utile a
     * l'intervalle entre deux rafraichissements legitimes.
     */
    public static final Duration REFRESH_LIFETIME = Duration.ofHours(8);

    private static final Logger LOGGER = Logger.getLogger(TokenIssuer.class.getName());

    private KeyPair keyPair;
    private Duration accessLifetime = DEFAULT_ACCESS_LIFETIME;

    /** Constructeur requis par CDI : la cle est resolue par {@link #initialise()}. */
    public TokenIssuer() {
    }

    /**
     * Constructeur d'essai : injecte directement la paire de cles.
     *
     * <p>Meme intention que le constructeur equivalent de {@code TokenVerifier} cote
     * API. Il evite aux tests de passer par une propriete systeme -- donc par un etat
     * global que des tests paralleles se disputeraient -- tout en exercant exactement
     * le meme code de signature et de verification qu'en production.
     */
    public TokenIssuer(KeyPair keyPair, Duration accessLifetime) {
        this.keyPair = keyPair;
        this.accessLifetime = accessLifetime;
    }

    @PostConstruct
    void initialise() {
        accessLifetime = configuredAccessLifetime();
        String configured = System.getProperty(SIGNING_KEY_PROPERTY);
        if (configured != null && !configured.isBlank()) {
            try {
                // Une seule valeur a configurer : la cle publique est recalculee.
                keyPair = Ed25519Keys.keyPairFromBase64Pkcs8(configured.trim());
                LOGGER.log(Level.INFO, "Cle de signature chargee depuis la configuration.");
                return;
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                // Pas de repli silencieux sur une cle tiree : une cle configuree mais
                // illisible est une erreur d'exploitation, pas une situation nominale.
                throw new IllegalStateException("Cle de signature " + SIGNING_KEY_PROPERTY
                        + " illisible : attendu un PKCS#8 Ed25519 en base64", e);
            }
        }
        try {
            keyPair = PasetoV4Public.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 indisponible", e);
        }
        LOGGER.log(Level.WARNING, () -> "Aucune cle configuree (" + SIGNING_KEY_PROPERTY
                + ") : paire tiree au demarrage, les jetons ne survivront pas a un "
                + "redemarrage. Cle publique a declarer sur l'API : " + publicKeyBase64());
    }

    // ------------------------------------------------------------------ codes

    /** Signe un code d'autorisation. Pied {@code eg.code.v1:<locataire>}. */
    public String signAuthorizationCode(AuthorizationCode code) throws GeneralSecurityException {
        return PasetoV4Public.sign(signingKey(), code.toJson(),
                TokenPurpose.AUTHORIZATION_CODE.footer(code.tenant()));
    }

    /**
     * Verifie un code d'autorisation <b>pour un etablissement donne</b> : pied,
     * signature, puis coherence de la charge utile. L'expiration et l'unicite d'usage
     * restent a la charge de l'appelant, qui seul sait quoi en faire.
     *
     * <p>Le locataire attendu est un argument, pas une donnee lue dans le code : c'est
     * ce qui fait qu'un code emis pour un autre etablissement est refuse ici, et non
     * accepte puis compare plus loin.
     */
    public Optional<AuthorizationCode> verifyAuthorizationCode(TenantId tenant, String code) {
        if (tenant == null) {
            return Optional.empty();
        }
        return PasetoV4Public
                .verify(verificationKey(), code, TokenPurpose.AUTHORIZATION_CODE.footer(tenant))
                .flatMap(payload -> AuthorizationCode.fromJson(tenant, payload));
    }

    // ----------------------------------------------------------------- jetons

    /** Signe un jeton d'acces. Pied {@code eg.access.v1:<locataire>}. */
    public IssuedToken signAccessToken(TenantId tenant, String subject, String role)
            throws GeneralSecurityException {
        Instant now = Instant.now();
        TokenClaims claims = TokenClaims.issue(ISSUER, ACCESS_AUDIENCE, subject, role,
                now, accessLifetime);
        String token = PasetoV4Public.sign(signingKey(), claims.toJson(),
                TokenPurpose.ACCESS.footer(tenant));
        return new IssuedToken(token, claims.expiresAt(), accessLifetime.toSeconds());
    }

    /** Signe un jeton de rafraichissement. Pied {@code eg.refresh.v1:<locataire>}. */
    public IssuedToken signRefreshToken(TenantId tenant, String subject, String role)
            throws GeneralSecurityException {
        Instant now = Instant.now();
        TokenClaims claims = TokenClaims.issue(ISSUER, REFRESH_AUDIENCE, subject, role,
                now, REFRESH_LIFETIME);
        String token = PasetoV4Public.sign(signingKey(), claims.toJson(),
                TokenPurpose.REFRESH.footer(tenant));
        return new IssuedToken(token, claims.expiresAt(), REFRESH_LIFETIME.toSeconds());
    }

    /**
     * Verifie un jeton de rafraichissement pour un etablissement donne, destinataire et
     * expiration compris.
     *
     * <p>Contrairement au code, ce jeton peut etre presente par un navigateur dont
     * l'horloge derive : la tolerance de {@link TokenClaims#CLOCK_SKEW} s'applique.
     */
    public Optional<TokenClaims> verifyRefreshToken(TenantId tenant, String token) {
        if (tenant == null) {
            return Optional.empty();
        }
        return PasetoV4Public.verify(verificationKey(), token, TokenPurpose.REFRESH.footer(tenant))
                .flatMap(TokenClaims::fromJson)
                .filter(claims -> claims.isAcceptableAt(Instant.now(), ISSUER, REFRESH_AUDIENCE));
    }

    // -------------------------------------------------------------------- cles

    /** @return la cle publique au format brut PASETO, en base64url -- a declarer sur l'API. */
    public String publicKeyBase64() {
        return PasetoV4Public.encodePublicKey(verificationKey());
    }

    public PublicKey verificationKey() {
        return keyPair.getPublic();
    }

    /** @return la duree de vie courante d'un jeton d'acces. */
    public Duration accessLifetime() {
        return accessLifetime;
    }

    private PrivateKey signingKey() {
        return keyPair.getPrivate();
    }

    private static Duration configuredAccessLifetime() {
        String configured = System.getProperty(LIFETIME_PROPERTY);
        if (configured == null || configured.isBlank()) {
            return DEFAULT_ACCESS_LIFETIME;
        }
        try {
            long seconds = Long.parseLong(configured.trim());
            if (seconds < 60 || seconds > 3600) {
                throw new NumberFormatException("hors bornes");
            }
            return Duration.ofSeconds(seconds);
        } catch (NumberFormatException e) {
            LOGGER.log(Level.WARNING, () -> LIFETIME_PROPERTY
                    + " ignoree (60 a 3600 secondes attendues), defaut applique.");
            return DEFAULT_ACCESS_LIFETIME;
        }
    }

    /**
     * Jeton emis.
     *
     * @param token     la chaine a remettre au client
     * @param expiresAt instant d'expiration
     * @param expiresIn duree de vie en secondes, pour le champ OAuth du meme nom
     */
    public record IssuedToken(String token, Instant expiresAt, long expiresIn) {
    }
}
