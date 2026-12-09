package tn.supcom.examguard.api.distribution;

import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonException;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.json.stream.JsonParser;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.core.UriInfo;
import tn.supcom.examguard.api.copies.ExamPdfInput;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.security.Principal;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

@Path("/t/{tenant}/exam-sessions")
@Produces(MediaType.APPLICATION_JSON)
@RequestScoped
public class ExamSessionResource {
    private static final String PDF = "application/pdf";
    private static final int MAX_JSON_BYTES = 16 * 1024;
    private static final int MAX_RECIPIENTS = 50;
    private static final Pattern RECIPIENT_ID = Pattern.compile("[A-Za-z0-9_.@-]{1,128}");
    private static final Set<String> SESSION_FIELDS = Set.of("title", "subject", "examAt", "opensAt", "closesAt");

    @Inject
    ExamDistributionService distribution;

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ENSEIGNANT)
    public Response create(@PathParam("tenant") String tenant, InputStream body,
                           @Context SecurityContext security, @Context UriInfo uri) {
        TenantId scope = requireTenant(tenant);
        String teacher = requireTeacher(security);
        JsonObject request = readJson(body);
        if (!request.keySet().equals(SESSION_FIELDS)) {
            throw new DistributionException(400, "INVALID_SESSION", "Champs de session d'examen invalides.");
        }
        DistributionRepository.Session session = distribution.create(scope, teacher,
                text(request, "title"), text(request, "subject"),
                instant(request, "examAt"), instant(request, "opensAt"), instant(request, "closesAt"));
        URI location = uri.getAbsolutePathBuilder().segment(session.id().toString()).build();
        return noStore(Response.created(location).entity(sessionJson(session)));
    }

    @GET
    @Path("/{sessionId}")
    @RolesAllowed(Roles.ENSEIGNANT)
    public Response get(@PathParam("tenant") String tenant, @PathParam("sessionId") String sessionId,
                        @Context SecurityContext security) {
        DistributionRepository.Session session = distribution.get(requireTenant(tenant),
                requireTeacher(security), parseSessionId(sessionId));
        return noStore(Response.ok(sessionJson(session)));
    }

    @POST
    @Path("/{sessionId}/versions")
    @Consumes(PDF)
    @RolesAllowed(Roles.ENSEIGNANT)
    public Response upload(@PathParam("tenant") String tenant, @PathParam("sessionId") String sessionId,
                           InputStream body, @Context SecurityContext security) {
        DistributionRepository.Version version = distribution.upload(requireTenant(tenant),
                requireTeacher(security), parseSessionId(sessionId), readSourcePdf(body));
        return noStore(Response.status(Response.Status.CREATED).entity(Json.createObjectBuilder()
                .add("versionId", version.id().toString())
                .add("sessionId", version.sessionId().toString())
                .add("number", version.number())
                .add("originalSha256", version.sha256())
                .build()));
    }

    @POST
    @Path("/{sessionId}/publish")
    @Consumes(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ENSEIGNANT)
    public Response publish(@PathParam("tenant") String tenant, @PathParam("sessionId") String sessionId,
                            InputStream body, @Context SecurityContext security, @Context UriInfo uri) {
        TenantId scope = requireTenant(tenant);
        UUID id = parseSessionId(sessionId);
        List<ExamDistributionService.PublishedCopy> published = distribution.publish(scope,
                requireTeacher(security), id, recipients(readJson(body)));
        JsonArrayBuilder copies = Json.createArrayBuilder();
        for (ExamDistributionService.PublishedCopy copy : published) {
            String download = uri.getBaseUriBuilder().path("t").segment(scope.value(), "exam-copies",
                    copy.copyId().toString(), "download").build().getRawPath();
            copies.add(Json.createObjectBuilder()
                    .add("copyId", copy.copyId().toString())
                    .add("recipientId", copy.recipientId())
                    .add("downloadUrl", download));
        }
        return noStore(Response.ok(Json.createObjectBuilder()
                .add("sessionId", id.toString())
                .add("copies", copies)
                .build()));
    }

    @POST
    @Path("/{sessionId}/revoke")
    @RolesAllowed(Roles.ENSEIGNANT)
    public Response revoke(@PathParam("tenant") String tenant, @PathParam("sessionId") String sessionId,
                           @Context SecurityContext security) {
        distribution.revoke(requireTenant(tenant), requireTeacher(security), parseSessionId(sessionId));
        return noStore(Response.noContent());
    }

    private static TenantId requireTenant(String tenant) {
        return TenantId.parse(tenant).orElseThrow(() ->
                new DistributionException(404, "SESSION_NOT_FOUND", "Session d'examen introuvable."));
    }

    private static String requireTeacher(SecurityContext security) {
        Principal principal = security == null ? null : security.getUserPrincipal();
        if (principal == null) {
            throw new DistributionException(401, "UNAUTHORIZED", "Authentification requise.");
        }
        return principal.getName();
    }

    private static UUID parseSessionId(String value) {
        if (value != null && value.length() == 36) {
            try {
                UUID id = UUID.fromString(value);
                if (id.toString().equalsIgnoreCase(value)) {
                    return id;
                }
            } catch (IllegalArgumentException ignored) {
                // Meme reponse pour tous les UUID invalides.
            }
        }
        throw new DistributionException(400, "INVALID_SESSION_ID", "Identifiant de session invalide.");
    }

    private static JsonObject readJson(InputStream body) {
        if (body == null) {
            throw invalidJson();
        }
        byte[] bytes;
        try {
            bytes = body.readNBytes(MAX_JSON_BYTES + 1);
        } catch (IOException e) {
            throw new DistributionException(400, "INVALID_JSON", "Lecture du document JSON impossible.", e);
        }
        if (bytes.length > MAX_JSON_BYTES) {
            throw new DistributionException(413, "JSON_TOO_LARGE", "Document JSON de plus de 16 Kio.");
        }
        try (JsonParser parser = Json.createParser(new ByteArrayInputStream(bytes))) {
            if (!parser.hasNext() || parser.next() != JsonParser.Event.START_OBJECT) {
                throw invalidJson();
            }
            JsonObject request = parser.getObject();
            if (parser.hasNext()) {
                throw invalidJson();
            }
            return request;
        } catch (JsonException e) {
            throw new DistributionException(400, "INVALID_JSON", "Document JSON invalide.", e);
        }
    }

    private static DistributionException invalidJson() {
        return new DistributionException(400, "INVALID_JSON", "Document JSON invalide.");
    }

    private static String text(JsonObject request, String field) {
        if (request.get(field) instanceof JsonString json) {
            return json.getString();
        }
        throw new DistributionException(400, "INVALID_SESSION", "Champ de session invalide : " + field + ".");
    }

    private static Instant instant(JsonObject request, String field) {
        try {
            return Instant.parse(text(request, field));
        } catch (DateTimeParseException e) {
            throw new DistributionException(400, "INVALID_SESSION", "Date ISO-8601 invalide : " + field + ".", e);
        }
    }

    private static List<String> recipients(JsonObject request) {
        if (request.size() != 1 || !(request.get("recipientIds") instanceof JsonArray array)
                || array.isEmpty() || array.size() > MAX_RECIPIENTS) {
            throw new DistributionException(400, "INVALID_RECIPIENTS", "De 1 a 50 destinataires sont requis.");
        }
        Set<String> ids = new LinkedHashSet<>();
        for (JsonValue value : array) {
            if (!(value instanceof JsonString recipient) || !RECIPIENT_ID.matcher(recipient.getString()).matches()
                    || !ids.add(recipient.getString())) {
                throw new DistributionException(400, "INVALID_RECIPIENTS", "Identifiant destinataire invalide ou en double.");
            }
        }
        return List.copyOf(ids);
    }

    private static ExamPdfInput.Source readSourcePdf(InputStream body) {
        try {
            return ExamPdfInput.readSource(body);
        } catch (WebApplicationException e) {
            throw switch (e.getResponse().getStatus()) {
                case 413 -> new DistributionException(413, "PDF_TOO_LARGE", "Document de plus de 20 Mio.", e);
                case 400 -> new DistributionException(400, "INVALID_PDF", "Un PDF non chiffre de 1 a 50 pages est requis.", e);
                case 422 -> new DistributionException(422, "PDF_NOT_MARKABLE", "Le sujet ne peut pas etre marque.", e);
                default -> e;
            };
        }
    }

    private static JsonObject sessionJson(DistributionRepository.Session session) {
        JsonObjectBuilder result = Json.createObjectBuilder()
                .add("sessionId", session.id().toString())
                .add("teacher", session.teacher())
                .add("title", session.title())
                .add("subject", session.subject())
                .add("examAt", session.examAt().toString())
                .add("opensAt", session.opensAt().toString())
                .add("closesAt", session.closesAt().toString());
        addNullableInstant(result, "publishedAt", session.publishedAt());
        addNullableInstant(result, "revokedAt", session.revokedAt());
        return result.build();
    }

    private static void addNullableInstant(JsonObjectBuilder result, String field, Instant timestamp) {
        if (timestamp == null) {
            result.addNull(field);
        } else {
            result.add(field, timestamp.toString());
        }
    }

    private static Response noStore(Response.ResponseBuilder response) {
        return response.header("Cache-Control", "no-store").build();
    }
}
