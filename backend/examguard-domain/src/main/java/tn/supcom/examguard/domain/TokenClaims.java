package tn.supcom.examguard.domain;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Revendications portees par un jeton PASETO v4.public.
 *
 * <p>Les noms de champs sont ceux du registre PASETO -- {@code iss}, {@code sub},
 * {@code aud}, {@code iat}, {@code exp}, {@code jti} -- plus {@code role}, propre a ce
 * projet. Les dates sont ecrites en RFC 3339, comme l'exige la specification.
 *
 * <p><b>Un seul role par jeton</b>, et non une liste : ES-AUZ-03 impose la separation
 * des pouvoirs, un compte ne portant qu'un role. Un jeton qui pourrait en porter
 * plusieurs rendrait cet invariant invisible a la lecture du jeton.
 *
 * <p>La charge utile d'un jeton PASETO v4.public est <b>signee, pas chiffree</b> :
 * tout porteur peut la lire. Rien de confidentiel n'y figure donc -- un identifiant de
 * compte, un role, trois horodatages. Aucune adresse, aucun nom, aucun droit fin.
 */
public record TokenClaims(
        String issuer,
        String audience,
        String subject,
        String role,
        String tokenId,
        Instant issuedAt,
        Instant expiresAt) {

    /**
     * Tolerance de desynchronisation entre l'horloge de l'IAM et celle de l'API.
     *
     * <p>Sans elle, deux machines dont les horloges derivent de quelques secondes
     * rejetteraient des jetons parfaitement valides, de facon intermittente et
     * difficile a diagnostiquer. Trente secondes restent negligeables devant la duree
     * de vie d'un jeton.
     */
    public static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

    public TokenClaims {
        if (issuer == null || issuer.isBlank() || audience == null || audience.isBlank()
                || subject == null || subject.isBlank() || tokenId == null || tokenId.isBlank()
                || issuedAt == null || expiresAt == null) {
            throw new IllegalArgumentException("revendication obligatoire absente");
        }
        if (!Roles.isKnown(role)) {
            throw new IllegalArgumentException("role inconnu : " + role);
        }
        if (!expiresAt.isAfter(issuedAt)) {
            throw new IllegalArgumentException("expiration anterieure a l'emission");
        }
    }

    /** Fabrique un jeu de revendications valide pour {@code lifetime} a partir de maintenant. */
    public static TokenClaims issue(String issuer, String audience, String subject,
                                    String role, Instant now, Duration lifetime) {
        return new TokenClaims(issuer, audience, subject, role,
                UUID.randomUUID().toString(), now, now.plus(lifetime));
    }

    /** @return la charge utile JSON a signer. */
    public byte[] toJson() {
        return Json.createObjectBuilder()
                .add("iss", issuer)
                .add("aud", audience)
                .add("sub", subject)
                .add("role", role)
                .add("jti", tokenId)
                .add("iat", issuedAt.toString())
                .add("exp", expiresAt.toString())
                .build()
                .toString()
                .getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Relit une charge utile.
     *
     * <p>Rend {@link Optional#empty()} pour toute charge utile illisible, incomplete ou
     * portant un role inconnu. Un jeton dont la signature est valide mais le contenu
     * aberrant doit etre refuse comme les autres : la signature prouve l'origine, pas
     * la coherence.
     */
    public static Optional<TokenClaims> fromJson(byte[] payload) {
        if (payload == null || payload.length == 0) {
            return Optional.empty();
        }
        try (JsonReader reader = Json.createReader(new ByteArrayInputStream(payload))) {
            JsonObject json = reader.readObject();
            return Optional.of(new TokenClaims(
                    json.getString("iss"),
                    json.getString("aud"),
                    json.getString("sub"),
                    json.getString("role"),
                    json.getString("jti"),
                    Instant.parse(json.getString("iat")),
                    Instant.parse(json.getString("exp"))));
            // DateTimeParseException, NullPointerException, ClassCastException,
            // JsonException et IllegalArgumentException derivent toutes de
            // RuntimeException : un seul bloc suffit, et aucune ne doit remonter.
        } catch (RuntimeException e) {
            // Volontairement muet : la cause d'un refus ne remonte pas au client.
            return Optional.empty();
        }
    }

    /**
     * @return {@code true} si le jeton est utilisable a cet instant, pour cet emetteur et
     *         ce destinataire.
     */
    public boolean isAcceptableAt(Instant now, String expectedIssuer, String expectedAudience) {
        return issuer.equals(expectedIssuer)
                && audience.equals(expectedAudience)
                && !now.isBefore(issuedAt.minus(CLOCK_SKEW))
                && now.isBefore(expiresAt.plus(CLOCK_SKEW));
    }
}
