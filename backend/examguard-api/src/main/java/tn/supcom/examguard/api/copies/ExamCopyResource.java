package tn.supcom.examguard.api.copies;

import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonObjectBuilder;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HEAD;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.core.UriInfo;
import tn.supcom.examguard.api.distribution.ExamDistributionService;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;
import tn.supcom.examguard.marking.seal.SealManifest;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.util.Optional;
import java.util.UUID;

@Path("/t/{tenant}/exam-copies")
@Produces(MediaType.APPLICATION_JSON)
@RequestScoped
public class ExamCopyResource {
    private static final String PDF = "application/pdf";

    @Inject
    ExamCopyStore store;

    @Inject
    ExamDistributionService distribution;

    @POST
    @Consumes(PDF)
    @RolesAllowed(Roles.ENSEIGNANT)
    public Response issue(@PathParam("tenant") String tenant,
                          @QueryParam("recipientId") String recipientId,
                          InputStream body, @Context UriInfo uri)
            throws GeneralSecurityException {
        requireDemoEnabled();
        TenantId scope = requireTenant(tenant);
        if (recipientId == null || !recipientId.matches("[A-Za-z0-9_.@-]{1,128}")) {
            throw new BadRequestException("Identifiant destinataire invalide");
        }
        byte[] pdf = ExamPdfInput.read(body);
        ExamPdfInput.validateSource(pdf);
        UUID copyId;
        try {
            copyId = store.issue(scope, recipientId, pdf)
                    .orElseThrow(() -> new WebApplicationException("Stockage de demonstration plein", 503));
        } catch (PdfFingerprint.PdfNotMarkableException e) {
            return noStore(Response.status(422).entity(Json.createObjectBuilder()
                    .add("error", "PDF_NOT_MARKABLE").add("message", e.getMessage()).build()));
        }

        URI download = uri.getAbsolutePathBuilder().path(copyId.toString()).path("download").build();
        return noStore(Response.created(download).entity(Json.createObjectBuilder()
                .add("copyId", copyId.toString())
                .add("downloadUrl", download.getRawPath())
                .build()));
    }

    @GET
    @RolesAllowed(Roles.RESPONSABLE_EXAMEN)
    public Response listMyCopies(@PathParam("tenant") String tenant,
                                 @DefaultValue("25") @QueryParam("limit") String limit,
                                 @QueryParam("after") String after,
                                 @Context SecurityContext security, @Context UriInfo uri) {
        TenantId scope = requireTenant(tenant);
        UUID cursor = after == null ? null : parseId(after);
        int pageSize;
        try {
            pageSize = Integer.parseInt(limit);
        } catch (NumberFormatException invalidLimit) {
            throw new BadRequestException("Limite de page invalide");
        }
        var page = distribution.listMyCopies(scope, security.getUserPrincipal().getName(), pageSize, cursor);
        var copies = Json.createArrayBuilder();
        for (var copy : page.copies()) {
            String downloadUrl = uri.getAbsolutePathBuilder().segment(copy.copyId().toString(), "download")
                    .build().getRawPath();
            copies.add(Json.createObjectBuilder()
                    .add("copyId", copy.copyId().toString())
                    .add("sessionId", copy.sessionId().toString())
                    .add("title", copy.title())
                    .add("subject", copy.subject())
                    .add("examAt", copy.examAt().toString())
                    .add("opensAt", copy.opensAt().toString())
                    .add("closesAt", copy.closesAt().toString())
                    .add("availability", copy.availability().name())
                    .add("remainingDownloads", copy.remainingDownloads())
                    .add("downloadUrl", downloadUrl));
        }
        var result = Json.createObjectBuilder().add("copies", copies);
        if (page.nextCursor() != null) {
            result.add("nextCursor", page.nextCursor().toString());
        }
        return noStore(Response.ok(result.build()));
    }

    @GET
    @Path("/{copyId}/download")
    @Produces(PDF)
    @RolesAllowed(Roles.RESPONSABLE_EXAMEN)
    public Response download(@PathParam("tenant") String tenant,
                             @PathParam("copyId") String copyId,
                             @Context SecurityContext security)
            throws GeneralSecurityException {
        TenantId scope = requireTenant(tenant);
        UUID id = parseId(copyId);
        String recipient = security.getUserPrincipal().getName();
        if (distribution.isConfigured()) {
            var download = distribution.download(scope, id, recipient);
            return noStore(attachment(download.pdf()).header("X-ExamGuard-Receipt-Id", download.receiptId()));
        }
        requireDemoEnabled();
        byte[] pdf = store.download(scope, id, recipient)
                .orElseThrow(NotFoundException::new);
        return noStore(attachment(pdf));
    }

    @HEAD
    @Path("/{copyId}/download")
    @Produces(PDF)
    @RolesAllowed(Roles.RESPONSABLE_EXAMEN)
    public Response headDownload(@PathParam("tenant") String tenant,
                                 @PathParam("copyId") String copyId,
                                 @Context SecurityContext security) throws GeneralSecurityException {
        // JAX-RS would otherwise route HEAD through GET and consume a download.
        if (distribution.isConfigured()) {
            return noStore(Response.status(405).allow("GET"));
        }
        return download(tenant, copyId, security);
    }

    @POST
    @Path("/verify")
    @Consumes(PDF)
    @RolesAllowed(Roles.AUDITEUR)
    public Response verify(@PathParam("tenant") String tenant,
                           @QueryParam("copyId") String copyId,
                           InputStream body, @Context SecurityContext security) throws GeneralSecurityException {
        TenantId scope = requireTenant(tenant);
        UUID id = parseId(copyId);
        ExamCopyStore.Verdict verdict;
        if (distribution.isConfigured()) {
            verdict = distribution.verify(scope, id, security.getUserPrincipal().getName(), ExamPdfInput.read(body));
        } else {
            requireDemoEnabled();
            verdict = store.verify(scope, id, ExamPdfInput.read(body)).orElseThrow(NotFoundException::new);
        }
        return noStore(Response.ok(Json.createObjectBuilder().add("verdict", verdict.name()).build()));
    }

    @POST
    @Path("/identify")
    @Consumes(PDF)
    @RolesAllowed(Roles.AUDITEUR)
    public Response identify(@PathParam("tenant") String tenant, InputStream body, @Context SecurityContext security)
            throws GeneralSecurityException {
        TenantId scope = requireTenant(tenant);
        var match = distribution.isConfigured()
                ? distribution.identify(scope, security.getUserPrincipal().getName(), ExamPdfInput.read(body))
                : identifyDemo(scope, body);
        JsonObjectBuilder result = Json.createObjectBuilder();
        match.ifPresentOrElse(
                found -> result.add("verdict", found.evidence().name()).add("copyId", found.copyId().toString()),
                () -> result.add("verdict", "INDETERMINATE"));
        return noStore(Response.ok(result.build()));
    }

    @POST
    @Path("/identify-exam")
    @Consumes(PDF)
    @RolesAllowed(Roles.AUDITEUR)
    public Response identifyExam(@PathParam("tenant") String tenant, InputStream body, @Context SecurityContext security) {
        TenantId scope = requireTenant(tenant);
        if (!distribution.isConfigured()) throw new NotFoundException();
        var hint = distribution.identifyExam(scope, security.getUserPrincipal().getName(), ExamPdfInput.read(body));
        return examResult(hint);
    }

    @POST
    @Path("/identify-exam")
    @Consumes({"image/png", "image/jpeg"})
    @RolesAllowed(Roles.AUDITEUR)
    public Response identifyBanner(@PathParam("tenant") String tenant, InputStream body, @Context SecurityContext security) {
        TenantId scope = requireTenant(tenant);
        if (!distribution.isConfigured()) throw new NotFoundException();
        return examResult(distribution.identifyBanner(scope, security.getUserPrincipal().getName(), readImage(body)));
    }

    private static byte[] readImage(InputStream body) {
        int limit = 10 * 1024 * 1024;
        try {
            byte[] image = body.readNBytes(limit + 1);
            if (image.length > limit) throw new WebApplicationException("Image de plus de 10 Mio", 413);
            return image;
        } catch (IOException e) {
            throw new BadRequestException("Image illisible");
        }
    }

    @POST
    @Path("/verify-seal")
    @Consumes(PDF)
    @RolesAllowed(Roles.AUDITEUR)
    public Response verifySeal(@PathParam("tenant") String tenant, InputStream body, @Context SecurityContext security) {
        TenantId scope = requireTenant(tenant);
        if (!distribution.isConfigured()) throw new NotFoundException();
        return sealResult(distribution.verifySeal(scope, security.getUserPrincipal().getName(), ExamPdfInput.read(body)));
    }

    @POST
    @Path("/verify-seal")
    @Consumes("image/png")
    @RolesAllowed(Roles.AUDITEUR)
    public Response verifySealPng(@PathParam("tenant") String tenant, @QueryParam("sessionId") String session,
                                  InputStream body, @Context SecurityContext security) {
        TenantId scope = requireTenant(tenant);
        if (!distribution.isConfigured()) throw new NotFoundException();
        return sealResult(distribution.verifySealPng(scope, security.getUserPrincipal().getName(),
                readImage(body), parseId(session)));
    }

    private static Response sealResult(Optional<SealManifest> manifest) {
        var result = Json.createObjectBuilder();
        manifest.ifPresentOrElse(m -> result.add("verdict", "MANIFEST_VALID")
                        .add("sessionId", m.examId().toString()).add("copyId", m.copyId().toString())
                        .add("issuedAt", java.time.Instant.ofEpochSecond(m.issuedAt()).toString()),
                () -> result.add("verdict", "INDETERMINATE"));
        return noStore(Response.ok(result.build()));
    }

    private static Response examResult(Optional<ExamDistributionService.ExamHint> hint) {
        var result = Json.createObjectBuilder();
        hint.ifPresentOrElse(
                found -> result.add("verdict", "WATERMARK_HINT").add("sessionId", found.sessionId().toString())
                        .add("agreement", found.agreement()),
                () -> result.add("verdict", "INDETERMINATE"));
        return noStore(Response.ok(result.build()));
    }

    private Optional<ExamCopyStore.Identification> identifyDemo(TenantId scope, InputStream body)
            throws GeneralSecurityException {
        requireDemoEnabled();
        return store.identify(scope, ExamPdfInput.read(body));
    }

    /**
     * Convertit le segment de chemin en {@link TenantId}.
     *
     * <p>Un segment mal forme donne un 404, et non un 400 : une route dont
     * l'etablissement n'existe pas est une route qui n'existe pas. C'est aussi la
     * reponse que donne deja le filtre d'authentification, donc les deux concordent.
     *
     * <p>Ce controle est redondant avec celui du filtre -- un appelant authentifie a
     * forcement franchi {@code RequestTenant} -- et c'est voulu : la ressource ne
     * suppose pas qu'un filtre l'a precedee.
     */
    private static TenantId requireTenant(String tenant) {
        return TenantId.parse(tenant).orElseThrow(NotFoundException::new);
    }

    private void requireDemoEnabled() {
        if (distribution.isConfigured() || !Boolean.getBoolean("examguard.copies.demo.enabled")) {
            throw new NotFoundException();
        }
    }

    private static UUID parseId(String value) {
        if (value == null || value.length() != 36) {
            throw new BadRequestException("Identifiant de copie invalide");
        }
        try {
            UUID id = UUID.fromString(value);
            if (id.toString().equalsIgnoreCase(value)) {
                return id;
            }
        } catch (IllegalArgumentException ignored) {
            // Meme reponse pour tous les UUID mal formes.
        }
        throw new BadRequestException("Identifiant de copie invalide");
    }

    private static Response noStore(Response.ResponseBuilder response) {
        return response.header("Cache-Control", "no-store").build();
    }

    private static Response.ResponseBuilder attachment(byte[] pdf) {
        return Response.ok(pdf).header("Content-Disposition", "attachment; filename=\"exam-copy.pdf\"");
    }
}
