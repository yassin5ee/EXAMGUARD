package tn.supcom.examguard.iam.oauth;

import jakarta.annotation.security.PermitAll;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.supcom.examguard.crypto.Argon2idHasher;
import tn.supcom.examguard.crypto.ClientPasswordHash;
import tn.supcom.examguard.crypto.Pkce;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.iam.auth.TokenIssuer;
import tn.supcom.examguard.iam.auth.UserAccount;
import tn.supcom.examguard.iam.auth.UserRepository;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * Point d'autorisation OAuth 2.1 : {@code /oauth/authorize}.
 *
 * <p>{@code GET} affiche le formulaire de connexion, {@code POST} le traite et redirige
 * vers le client avec un code d'autorisation.
 *
 * <p><b>L'ordre des controles est la securite de cet endpoint</b>, et il n'est pas
 * negociable :
 * <ol>
 *   <li>{@code client_id} connu ? Sinon on s'arrete <b>sans rediriger</b>.
 *   <li>{@code redirect_uri} enregistree pour ce client, en comparaison exacte ? Sinon
 *       on s'arrete <b>sans rediriger</b>.
 *   <li>seulement alors les autres parametres sont valides, et leurs erreurs partent
 *       <em>par</em> la redirection, comme l'exige la RFC.
 * </ol>
 *
 * <p>Inverser 1-2 et 3 donnerait une redirection ouverte : le serveur renverrait le
 * navigateur vers une URI non verifiee, depuis un domaine de confiance. C'est l'erreur
 * la plus courante dans les implementations maison de ce flot.
 *
 * <p><b>L'etablissement vient du client enregistre</b>, jamais d'un parametre de la
 * requete. Le client est deja valide a l'etape 1, et chaque client appartient a
 * exactement un etablissement : le locataire est donc connu sans que l'appelant ait
 * la moindre prise sur lui. Un parametre {@code tenant} que le navigateur pourrait
 * choisir serait precisement le contraire -- une invitation a s'authentifier contre
 * l'annuaire d'un autre etablissement.
 */
@Path("/oauth/authorize")
@RequestScoped
public class AuthorizeResource {

    private static final Pattern USERNAME = Pattern.compile("[a-zA-Z0-9_.@-]{1,64}");

    /**
     * Forme admise du parametre {@code state}.
     *
     * <p>Il est opaque pour le serveur, mais il est reporte dans du HTML et dans une
     * URL : le borner evite d'avoir a faire confiance a l'echappement seul, et evite
     * qu'un client n'y place une valeur de plusieurs mebioctets.
     */
    private static final Pattern STATE = Pattern.compile("[A-Za-z0-9._~-]{0,256}");

    private static final Logger LOGGER = Logger.getLogger(AuthorizeResource.class.getName());

    @Inject
    UserRepository users;

    @Inject
    ClientRegistry clients;

    @Inject
    TokenIssuer tokens;

    /** Affiche le formulaire de connexion. */
    @GET
    @PermitAll
    @Produces(MediaType.TEXT_HTML)
    public Response form(@QueryParam("response_type") String responseType,
                         @QueryParam("client_id") String clientId,
                         @QueryParam("redirect_uri") String redirectUri,
                         @QueryParam("state") String state,
                         @QueryParam("code_challenge") String codeChallenge,
                         @QueryParam("code_challenge_method") String codeChallengeMethod) {

        Optional<OAuthClient> client = validateClient(clientId, redirectUri);
        if (client.isEmpty()) {
            return localError("Client ou URI de redirection non reconnu.");
        }
        Optional<OAuthError> parameterError =
                validateParameters(responseType, state, codeChallenge, codeChallengeMethod);
        if (parameterError.isPresent()) {
            return redirectError(redirectUri, state, parameterError.get());
        }
        return html(Response.ok(LoginPage.render(clientId, redirectUri, state,
                codeChallenge, codeChallengeMethod, null)), URI.create(redirectUri));
    }

    /**
     * Traite le formulaire et delivre le code.
     *
     * <p>Le mot de passe arrive ici <b>en clair</b> : c'est un formulaire HTML, le
     * navigateur ne peut pas calculer SHA3-224 sans JavaScript, et cette page n'en
     * embarque volontairement aucun. Le pre-hachage est donc applique <em>ici</em>, cote
     * serveur, par {@link ClientPasswordHash}.
     *
     * <p>Ce que cela change, et il faut le dire : sur ce chemin le serveur voit le mot
     * de passe le temps de la requete. Le confinement qu'apportait le pre-hachage
     * navigateur ne joue plus. Ce qui subsiste -- et qui est l'essentiel -- c'est que
     * l'empreinte Argon2id stockee reste celle de {@code SHA3-224(mot_de_passe)}, donc
     * identique pour les deux chemins : un client qui calcule le pre-hachage lui-meme
     * reste compatible, sans migration d'annuaire. Un formulaire portant un calcul
     * SHA3-224 en JavaScript retablirait le confinement, et c'est la seule evolution
     * necessaire.
     *
     * <p>Le mot de passe est efface de la memoire avant le retour.
     */
    @POST
    @PermitAll
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.TEXT_HTML)
    public Response authorize(@FormParam("response_type") String responseType,
                              @FormParam("client_id") String clientId,
                              @FormParam("redirect_uri") String redirectUri,
                              @FormParam("state") String state,
                              @FormParam("code_challenge") String codeChallenge,
                              @FormParam("code_challenge_method") String codeChallengeMethod,
                              @FormParam("username") String username,
                              @FormParam("password") String password) {

        Optional<OAuthClient> client = validateClient(clientId, redirectUri);
        if (client.isEmpty()) {
            return localError("Client ou URI de redirection non reconnu.");
        }
        // Le locataire de toute la transaction, determine par l'enregistrement du
        // client et par rien d'autre.
        TenantId tenant = client.get().tenant();
        Optional<OAuthError> parameterError =
                validateParameters(responseType, state, codeChallenge, codeChallengeMethod);
        if (parameterError.isPresent()) {
            return redirectError(redirectUri, state, parameterError.get());
        }
        if (username == null || !USERNAME.matcher(username).matches()
                || password == null || password.isEmpty()) {
            return retry(clientId, redirectUri, state, codeChallenge, codeChallengeMethod);
        }

        byte[] secret = ClientPasswordHash.decode(
                ClientPasswordHash.of(password.toCharArray()));
        try {
            Optional<UserAccount> found = users.findByUsername(tenant, username);
            if (found.isEmpty() || !found.get().enabled()) {
                // Cout egal au cas nominal : le temps de reponse ne dit pas si le
                // compte existe.
                Argon2idHasher.dummyVerify(secret);
                return refused(tenant + "/" + username, "compte inconnu ou desactive",
                        clientId, redirectUri, state, codeChallenge, codeChallengeMethod);
            }
            UserAccount account = found.get();
            if (!Argon2idHasher.verify(secret, account.passwordHash())) {
                return refused(tenant + "/" + username, "empreinte non concordante",
                        clientId, redirectUri, state, codeChallenge, codeChallengeMethod);
            }

            AuthorizationCode code = AuthorizationCode.issue(tenant, account.username(),
                    account.role(), clientId, redirectUri, codeChallenge, Instant.now());
            String signed = tokens.signAuthorizationCode(code);
            LOGGER.log(Level.INFO, () -> "Code delivre : " + tenant + "/" + account.username()
                    + " (" + account.role() + ") pour " + clientId);

            // 302 vers le client, code et state en chaine de requete.
            return noStore(Response.status(Response.Status.FOUND)
                    .location(URI.create(redirectUri
                            + (redirectUri.indexOf('?') >= 0 ? "&" : "?")
                            + "code=" + encode(signed)
                            + (state == null || state.isEmpty() ? "" : "&state=" + encode(state)))));
        } catch (UserRepository.Unavailable e) {
            LOGGER.log(Level.WARNING, "Annuaire de comptes indisponible.");
            return redirectError(redirectUri, state, OAuthError.SERVER_ERROR);
        } catch (GeneralSecurityException e) {
            LOGGER.log(Level.SEVERE, e, () -> "Signature du code impossible");
            return redirectError(redirectUri, state, OAuthError.SERVER_ERROR);
        } finally {
            Arrays.fill(secret, (byte) 0);
            // Le String du mot de passe reste dans le tas jusqu'au ramassage : limite
            // inherente a @FormParam, que seul un pre-hachage navigateur leve.
        }
    }

    // ------------------------------------------------------------- validation

    /**
     * Valide le couple client / URI de redirection.
     *
     * <p>Les deux ensemble, jamais separement : une URI valide pour un autre client ne
     * vaut rien pour celui-ci.
     */
    private Optional<OAuthClient> validateClient(String clientId, String redirectUri) {
        return clients.findByClientId(clientId).filter(client -> client.allows(redirectUri));
    }

    private static Optional<OAuthError> validateParameters(String responseType, String state,
                                                           String codeChallenge, String method) {
        if (!"code".equals(responseType)) {
            // OAuth 2.1 a retire le flot implicite : "token" n'existe plus.
            return Optional.of(OAuthError.UNSUPPORTED_RESPONSE_TYPE);
        }
        if (state != null && !STATE.matcher(state).matches()) {
            return Optional.of(OAuthError.INVALID_REQUEST);
        }
        // PKCE obligatoire, et S256 seul. Un client ne negocie pas a la baisse la
        // securite du serveur : "plain" est refuse meme s'il est demande.
        if (!Pkce.isSupportedMethod(method) || !Pkce.isWellFormedChallenge(codeChallenge)) {
            return Optional.of(OAuthError.INVALID_REQUEST);
        }
        return Optional.empty();
    }

    // --------------------------------------------------------------- reponses

    private Response refused(String username, String reason, String clientId, String redirectUri,
                             String state, String codeChallenge, String method) {
        LOGGER.log(Level.INFO, () -> "Connexion refusee : " + username + " -- " + reason);
        return retry(clientId, redirectUri, state, codeChallenge, method);
    }

    /**
     * Re-affiche le formulaire avec un message unique.
     *
     * <p>Le meme message pour tous les cas d'echec -- compte inconnu, compte desactive,
     * mot de passe faux. Un message distinct par cas serait un oracle d'existence de
     * comptes.
     *
     * <p>Et un echec d'authentification ne part <b>pas</b> en redirection : renvoyer
     * {@code error=access_denied} au client des la premiere faute de frappe empecherait
     * l'utilisateur de reessayer, et apprendrait au client qu'une tentative a eu lieu.
     */
    private static Response retry(String clientId, String redirectUri, String state,
                                  String codeChallenge, String method) {
        return html(Response.status(Response.Status.UNAUTHORIZED)
                .entity(LoginPage.render(clientId, redirectUri, state, codeChallenge, method,
                        "Identifiant ou mot de passe incorrect.")), URI.create(redirectUri));
    }

    /** Erreur affichee sur place, sans redirection. */
    private static Response localError(String message) {
        return html(Response.status(Response.Status.BAD_REQUEST)
                .entity("<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\">"
                        + "<title>ExamGuard</title></head><body><h1>Demande invalide</h1><p>"
                        + LoginPage.escape(message) + "</p></body></html>"), null);
    }

    /** Erreur rendue au client par la redirection, {@code state} compris. */
    private static Response redirectError(String redirectUri, String state, OAuthError error) {
        return noStore(Response.status(Response.Status.FOUND)
                .location(URI.create(redirectUri
                        + (redirectUri.indexOf('?') >= 0 ? "&" : "?")
                        + "error=" + encode(error.code())
                        + (state == null || state.isEmpty() ? "" : "&state=" + encode(state)))));
    }

    private static Response html(Response.ResponseBuilder response, URI registeredRedirect) {
        return noStore(response
                .type(MediaType.TEXT_HTML + ";charset=UTF-8")
                // Aucun script n'est servi par cette page : l'interdire ferme la porte a
                // tout script injecte, et rend un XSS reflechi inexploitable.
                .header("Content-Security-Policy", loginContentSecurityPolicy(registeredRedirect))
                // Une page de connexion ne doit jamais etre encadree : ce serait du
                // detournement de clic sur le formulaire d'identification.
                .header("X-Frame-Options", "DENY")
                .header("Referrer-Policy", "no-referrer")
                .header("X-Content-Type-Options", "nosniff"));
    }

    static String loginContentSecurityPolicy(URI registeredRedirect) {
        // Chromium applique form-action aussi a la redirection qui suit le POST.
        String formAction = registeredRedirect == null ? "'none'" : "'self' "
                + registeredRedirect.getScheme() + "://" + registeredRedirect.getRawAuthority();
        return "default-src 'none'; style-src 'unsafe-inline'; form-action " + formAction + "; frame-ancestors 'none'";
    }

    private static Response noStore(Response.ResponseBuilder response) {
        // Un code d'autorisation figure dans l'URL de redirection : aucun cache
        // intermediaire ne doit en garder trace.
        return response.header("Cache-Control", "no-store").header("Pragma", "no-cache").build();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
