package tn.supcom.examguard.iam.oauth;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Le code d'autorisation, <b>porte par le jeton lui-meme</b>.
 *
 * <p>C'est le coeur de l'octroi sans etat. Dans une implementation classique,
 * {@code /authorize} ecrit une ligne dans une table -- code, sujet, client, defi PKCE,
 * expiration -- et {@code /token} la relit puis la supprime. Ici il n'y a pas de table :
 * le code <em>est</em> un jeton PASETO v4.public signe, qui transporte tout ce que
 * l'etape d'echange aura besoin de savoir.
 *
 * <pre>
 *   code = v4.public.BASE64URL(charge_utile ‖ signature).BASE64URL("eg.code.v1:supcom")
 *
 *   charge utile = { sub, role, client_id, redirect_uri, code_challenge,
 *                    jti, iat, exp }
 * </pre>
 *
 * <p>Le locataire est dans le <b>pied</b>, pas dans la charge utile : une seule source
 * de verite, verifiee avant toute lecture. Un code emis pour {@code supcom} echoue donc
 * a la verification d'un echange mene pour {@code enit}, sans qu'aucun champ n'ait a
 * etre compare.
 *
 * <p><b>Ce que chaque liaison empeche.</b> Aucune n'est decorative :
 * <ul>
 *   <li>{@code client_id} : un autre client ne peut pas echanger ce code. Sans cette
 *       liaison, un client malveillant enregistre sur le meme serveur redimerait les
 *       codes destines a un autre ;
 *   <li>{@code redirect_uri} : l'echange exige la meme URI que l'autorisation, comme
 *       l'impose la RFC 6749 section 4.1.3 ;
 *   <li>{@code code_challenge} : sans le verifieur correspondant, un code intercepte
 *       est inutilisable ;
 *   <li>{@code exp} : soixante secondes, le temps d'une redirection de navigateur ;
 *   <li>{@code jti} : identifiant unique, qui rend l'unicite d'usage verifiable
 *       (voir {@link ReplayGuard}).
 * </ul>
 *
 * <p>La charge utile est <b>lisible</b> par qui detient le code -- v4.public signe et ne
 * chiffre pas. Rien de secret n'y figure donc : le defi PKCE est deja public par
 * construction, et le sujet et le role sont ce que le porteur legitime obtiendra de
 * toute facon. Ce qui n'y figure pas, c'est le verifieur.
 */
public record AuthorizationCode(
        TenantId tenant,
        String subject,
        String role,
        String clientId,
        String redirectUri,
        String codeChallenge,
        String codeId,
        Instant issuedAt,
        Instant expiresAt) {

    /**
     * Duree de vie d'un code : soixante secondes.
     *
     * <p>La RFC 6749 recommande au maximum dix minutes. Soixante secondes suffisent
     * largement a une redirection de navigateur suivie d'un appel reseau, et reduisent
     * d'autant la fenetre pendant laquelle un code intercepte vaut quelque chose. Cette
     * brievete est aussi ce qui borne la memoire du registre anti-rejeu.
     */
    public static final Duration LIFETIME = Duration.ofSeconds(60);

    public AuthorizationCode {
        if (tenant == null) {
            throw new IllegalArgumentException("le locataire est obligatoire");
        }
        if (subject == null || subject.isBlank() || clientId == null || clientId.isBlank()
                || redirectUri == null || redirectUri.isBlank()
                || codeChallenge == null || codeChallenge.isBlank()
                || codeId == null || codeId.isBlank()
                || issuedAt == null || expiresAt == null) {
            throw new IllegalArgumentException("code d'autorisation incomplet");
        }
        if (!Roles.isKnown(role)) {
            throw new IllegalArgumentException("role inconnu : " + role);
        }
        if (!expiresAt.isAfter(issuedAt)) {
            throw new IllegalArgumentException("expiration anterieure a l'emission");
        }
    }

    /** Fabrique un code valide pour {@link #LIFETIME} a partir de {@code now}. */
    public static AuthorizationCode issue(TenantId tenant, String subject, String role,
                                          String clientId, String redirectUri,
                                          String codeChallenge, Instant now) {
        return new AuthorizationCode(tenant, subject, role, clientId, redirectUri,
                codeChallenge, UUID.randomUUID().toString(), now, now.plus(LIFETIME));
    }

    public byte[] toJson() {
        return Json.createObjectBuilder()
                .add("sub", subject)
                .add("role", role)
                .add("cid", clientId)
                .add("uri", redirectUri)
                .add("cha", codeChallenge)
                .add("jti", codeId)
                .add("iat", issuedAt.toString())
                .add("exp", expiresAt.toString())
                .build()
                .toString()
                .getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Relit une charge utile ; vide pour tout contenu illisible ou incoherent.
     *
     * <p>Le locataire n'est pas dans la charge utile : il est <b>fourni par
     * l'appelant</b>, qui l'a obtenu du pied deja verifie. C'est ce qui garantit qu'un
     * code relu porte le locataire contre lequel sa signature a ete controlee, et non
     * un locataire que la charge utile aurait pu annoncer.
     */
    public static Optional<AuthorizationCode> fromJson(TenantId tenant, byte[] payload) {
        if (tenant == null || payload == null || payload.length == 0) {
            return Optional.empty();
        }
        try (JsonReader reader = Json.createReader(new ByteArrayInputStream(payload))) {
            JsonObject json = reader.readObject();
            return Optional.of(new AuthorizationCode(
                    tenant,
                    json.getString("sub"),
                    json.getString("role"),
                    json.getString("cid"),
                    json.getString("uri"),
                    json.getString("cha"),
                    json.getString("jti"),
                    Instant.parse(json.getString("iat")),
                    Instant.parse(json.getString("exp"))));
        } catch (RuntimeException e) {
            // Muet : la cause d'un refus ne remonte pas au client.
            return Optional.empty();
        }
    }

    /**
     * @return {@code true} si le code n'est pas expire. Aucune tolerance d'horloge n'est
     *         accordee ici, contrairement aux jetons d'acces : le code est emis et
     *         consomme par <b>la meme machine</b>, il n'y a donc aucune derive a absorber,
     *         et toute tolerance ne ferait qu'allonger la fenetre d'interception.
     */
    public boolean isLiveAt(Instant now) {
        return !now.isBefore(issuedAt) && now.isBefore(expiresAt);
    }
}
