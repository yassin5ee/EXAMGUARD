package tn.supcom.examguard.iam.oauth;

import jakarta.annotation.security.PermitAll;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.supcom.examguard.crypto.Pkce;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.domain.TokenClaims;
import tn.supcom.examguard.iam.auth.TokenIssuer;

import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Point d'echange OAuth 2.1 : {@code /oauth/token}.
 *
 * <p>Deux octrois sont pris en charge, {@code authorization_code} et
 * {@code refresh_token}. Tous deux sont <b>sans etat</b> : la decision ne depend que de
 * la signature du jeton presente, jamais d'une table de codes ou de sessions.
 *
 * <p><b>Les six controles de l'octroi par code</b>, dans cet ordre, chacun
 * indispensable :
 * <ol>
 *   <li><b>pied</b> {@code eg.code.v1} -- c'est bien un code, pas un jeton d'acces ou
 *       de rafraichissement reinjecte ici ;
 *   <li><b>signature</b> Ed25519 -- il vient de ce serveur et n'a pas ete retouche ;
 *   <li><b>expiration</b> -- moins de soixante secondes ;
 *   <li><b>client</b> -- le {@code client_id} presente est celui auquel le code a ete
 *       delivre ;
 *   <li><b>URI de redirection</b> -- la meme qu'a l'autorisation (RFC 6749, 4.1.3) ;
 *   <li><b>PKCE</b> -- {@code SHA-256(code_verifier)} egale le defi inscrit dans le
 *       code ;
 *   <li><b>unicite</b> -- le {@code jti} n'a pas deja ete consomme.
 * </ol>
 *
 * <p>Tout echec renvoie le meme {@code invalid_grant}, sans preciser lequel des sept
 * controles a echoue : distinguer "code expire" de "verifieur faux" renseignerait un
 * attaquant sur ce qu'il detient.
 *
 * <p><b>L'etablissement vient du client enregistre.</b> {@code client_id} est
 * obligatoire sur les deux octrois, et chaque client appartient a un seul
 * etablissement : le locataire attendu est donc connu avant toute verification de
 * jeton, et sert a construire le pied attendu. Un code emis pour {@code supcom} et
 * presente avec un {@code client_id} de {@code enit} echoue des le controle 1 -- il
 * n'est pas lu puis rejete, il n'est pas lu du tout.
 */
@Path("/oauth")
@RequestScoped
public class TokenResource {

    private static final Logger LOGGER = Logger.getLogger(TokenResource.class.getName());

    @Inject
    TokenIssuer tokens;

    @Inject
    ClientRegistry clients;

    @Inject
    ReplayGuard replayGuard;

    @POST
    @Path("/token")
    @PermitAll
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    public Response token(@FormParam("grant_type") String grantType,
                          @FormParam("code") String code,
                          @FormParam("redirect_uri") String redirectUri,
                          @FormParam("client_id") String clientId,
                          @FormParam("code_verifier") String codeVerifier,
                          @FormParam("refresh_token") String refreshToken) {

        if (grantType == null) {
            return error(OAuthError.INVALID_REQUEST);
        }
        return switch (grantType) {
            case "authorization_code" ->
                    authorizationCodeGrant(code, redirectUri, clientId, codeVerifier);
            case "refresh_token" -> refreshTokenGrant(refreshToken, clientId);
            // Les octrois retires par OAuth 2.1 -- "password" (ROPC) et "implicit" --
            // tombent ici, comme tout octroi inconnu. Ils ne sont pas simplement
            // absents : ils sont refuses.
            default -> error(OAuthError.UNSUPPORTED_GRANT_TYPE);
        };
    }

    private Response authorizationCodeGrant(String code, String redirectUri, String clientId,
                                            String codeVerifier) {
        if (code == null || redirectUri == null || clientId == null || codeVerifier == null) {
            return error(OAuthError.INVALID_REQUEST);
        }
        // Le client doit exister, mais son authentification n'est pas requise : un client
        // public n'a pas de secret, et c'est PKCE qui joue ce role.
        Optional<OAuthClient> client = clients.findByClientId(clientId);
        if (client.isEmpty()) {
            return error(OAuthError.INVALID_CLIENT);
        }
        TenantId tenant = client.get().tenant();

        // 1 et 2 : pied -- objectif ET etablissement -- puis signature.
        Optional<AuthorizationCode> verified = tokens.verifyAuthorizationCode(tenant, code);
        if (verified.isEmpty()) {
            return refuse("code illisible, mal signe, du mauvais type,"
                    + " ou emis pour un autre etablissement");
        }
        AuthorizationCode granted = verified.get();

        // 3 : expiration.
        if (!granted.isLiveAt(Instant.now())) {
            return refuse("code expire");
        }
        // 4 : le code appartient bien a ce client.
        if (!granted.clientId().equals(clientId)) {
            return refuse("code delivre a un autre client");
        }
        // 5 : la redirection presentee est celle de l'autorisation.
        if (!granted.redirectUri().equals(redirectUri)) {
            return refuse("redirect_uri differente de celle de l'autorisation");
        }
        // 6 : PKCE.
        if (!Pkce.verify(codeVerifier, granted.codeChallenge())) {
            return refuse("verifieur PKCE non concordant");
        }
        // 7 : unicite d'usage, en dernier -- inutile de consommer un jti si l'un des
        // controles precedents echoue, sinon un code valide serait brule par une
        // tentative malformee. C'est la seule raison pour laquelle cet ordre compte.
        if (!replayGuard.consume(granted.codeId(), granted.expiresAt())) {
            LOGGER.log(Level.WARNING, () -> "Rejeu de code detecte pour "
                    + granted.subject() + " (client " + clientId + ")");
            return refuse("code deja utilise");
        }

        return issue(tenant, granted.subject(), granted.role(), "code");
    }

    /**
     * Octroi par rafraichissement, avec <b>rotation</b>.
     *
     * <p>Chaque usage produit un nouveau jeton de rafraichissement. OAuth 2.1 impose
     * soit la rotation, soit un client authentifie ; les clients publics n'ayant pas de
     * secret, c'est la rotation qui s'applique.
     *
     * <p><b>Limite assumee, et elle est reelle.</b> La rotation n'a tout son sens
     * qu'avec une detection de reutilisation : voir passer deux fois le meme jeton de
     * rafraichissement signifie qu'il a fuite, et devrait invalider toute la lignee.
     * Detecter cela demande de retenir les jetons consommes pendant leurs huit heures
     * de vie -- pas les soixante secondes d'un code -- ce qui n'est plus une garde
     * bornee mais un veritable stockage de sessions. C'est le point ou l'absence d'etat
     * cesse d'etre tenable, et c'est precisement ce que la base PostgreSQL apportera.
     * En l'etat, un jeton de rafraichissement derobe reste utilisable jusqu'a son
     * expiration, en parallele du jeton legitime.
     */
    private Response refreshTokenGrant(String refreshToken, String clientId) {
        if (refreshToken == null || clientId == null) {
            return error(OAuthError.INVALID_REQUEST);
        }
        Optional<OAuthClient> client = clients.findByClientId(clientId);
        if (client.isEmpty()) {
            return error(OAuthError.INVALID_CLIENT);
        }
        TenantId tenant = client.get().tenant();
        Optional<TokenClaims> claims = tokens.verifyRefreshToken(tenant, refreshToken);
        if (claims.isEmpty()) {
            return refuse("jeton de rafraichissement invalide, expire, du mauvais type,"
                    + " ou emis pour un autre etablissement");
        }
        return issue(tenant, claims.get().subject(), claims.get().role(), "rafraichissement");
    }

    /** Emet le couple acces + rafraichissement, au format de la RFC 6749, section 5.1. */
    private Response issue(TenantId tenant, String subject, String role, String via) {
        try {
            TokenIssuer.IssuedToken access = tokens.signAccessToken(tenant, subject, role);
            TokenIssuer.IssuedToken refresh = tokens.signRefreshToken(tenant, subject, role);
            LOGGER.log(Level.INFO, () -> "Jeton d'acces emis pour " + tenant + "/" + subject
                    + " (" + role + ") par " + via);
            return noStore(Response.ok(Json.createObjectBuilder()
                    .add("access_token", access.token())
                    .add("token_type", "Bearer")
                    .add("expires_in", access.expiresIn())
                    .add("refresh_token", refresh.token())
                    // Le role n'est pas une revendication OAuth normalisee ; il est
                    // repris ici pour que la PWA sache quelle interface afficher. Elle
                    // ne doit rien en deduire sur ses droits : la decision appartient
                    // a l'API, qui lit le role dans le jeton signe.
                    .add("role", role)
                    // L'etablissement, pour que la PWA sache quel prefixe employer sur
                    // l'API : /api/t/<tenant>/... Elle n'en deduit aucun droit.
                    .add("tenant", tenant.value())
                    .build()));
        } catch (GeneralSecurityException e) {
            LOGGER.log(Level.SEVERE, e, () -> "Emission impossible");
            return error(OAuthError.SERVER_ERROR);
        }
    }

    /**
     * Metadonnees du serveur d'autorisation (RFC 8414).
     *
     * <p>Permet a une bibliotheque cliente de se configurer seule. Le document annonce
     * aussi ce qui n'est <b>pas</b> pris en charge, et c'est la partie interessante :
     * {@code code} est le seul {@code response_type}, {@code S256} la seule methode
     * PKCE. Un client conforme sait donc d'avance qu'il ne peut ni demander le flot
     * implicite ni retomber sur {@code plain}.
     */
    @GET
    @Path("/.well-known/oauth-authorization-server")
    @PermitAll
    @Produces(MediaType.APPLICATION_JSON)
    public Response metadata() {
        return Response.ok(Json.createObjectBuilder()
                .add("issuer", TokenIssuer.ISSUER)
                .add("authorization_endpoint", "/iam/oauth/authorize")
                .add("token_endpoint", "/iam/oauth/token")
                .add("response_types_supported", Json.createArrayBuilder().add("code"))
                .add("grant_types_supported", Json.createArrayBuilder()
                        .add("authorization_code").add("refresh_token"))
                .add("code_challenge_methods_supported",
                        Json.createArrayBuilder().add(Pkce.METHOD_S256))
                .add("token_endpoint_auth_methods_supported",
                        Json.createArrayBuilder().add("none"))
                // Extension propre au projet : les jetons sont des PASETO v4.public, non
                // des JWT, donc il n'y a pas de jwks_uri a annoncer. La cle de
                // verification se recupere ici, au format brut de 32 octets en base64url.
                .add("paseto_public_key_endpoint", "/iam/oauth/paseto-key")
                .add("paseto_token_version", "v4.public")
                .build())
                .header("Cache-Control", "public, max-age=3600")
                .build();
    }

    /**
     * Cle publique de verification.
     *
     * <p>Sert au deploiement : la valeur retournee est celle a declarer dans
     * {@code examguard.iam.public-key} sur l'API. Publier une cle publique n'est pas une
     * fuite -- c'est sa fonction -- et cela evite de la recopier a la main, donc de se
     * tromper.
     */
    @GET
    @Path("/paseto-key")
    @PermitAll
    @Produces(MediaType.APPLICATION_JSON)
    public Response publicKey() {
        return Response.ok(Json.createObjectBuilder()
                .add("algorithm", "Ed25519")
                .add("token_version", "v4.public")
                .add("public_key", tokens.publicKeyBase64())
                .build())
                .header("Cache-Control", "public, max-age=3600")
                .build();
    }

    // --------------------------------------------------------------- reponses

    /**
     * Refus d'octroi.
     *
     * <p>La raison est journalisee pour l'exploitant, et <b>jamais</b> transmise au
     * client, qui recoit toujours le meme {@code invalid_grant}.
     */
    private static Response refuse(String reason) {
        LOGGER.log(Level.INFO, () -> "Echange refuse : " + reason);
        return error(OAuthError.INVALID_GRANT);
    }

    private static Response error(OAuthError error) {
        Response.ResponseBuilder response = Response.status(error.status())
                .entity(Json.createObjectBuilder().add("error", error.code()).build());
        if (error == OAuthError.INVALID_CLIENT) {
            // RFC 6749, section 5.2 : un 401 doit porter un defi d'authentification.
            response.header("WWW-Authenticate", "Basic realm=\"examguard-iam\"");
        }
        return noStore(response);
    }

    private static Response noStore(Response.ResponseBuilder response) {
        return response.header("Cache-Control", "no-store").header("Pragma", "no-cache").build();
    }
}
