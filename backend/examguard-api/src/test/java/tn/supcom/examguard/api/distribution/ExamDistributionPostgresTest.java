package tn.supcom.examguard.api.distribution;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.postgresql.ds.PGSimpleDataSource;
import tn.supcom.examguard.api.copies.ExamCopyStore.Evidence;
import tn.supcom.examguard.api.copies.ExamCopyStore.Identification;
import tn.supcom.examguard.api.copies.ExamCopyStore.Verdict;
import tn.supcom.examguard.api.copies.ExamPdfInput;
import tn.supcom.examguard.api.distribution.ExamDistributionService.CopyAvailability;
import tn.supcom.examguard.api.distribution.ExamDistributionService.CopySummary;
import tn.supcom.examguard.crypto.Argon2idHasher;
import tn.supcom.examguard.crypto.ClientPasswordHash;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;
import tn.supcom.examguard.marking.watermark.PdfWatermark;
import tn.supcom.examguard.marking.watermark.WatermarkCode;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Exercises the distribution migration on an already initialized, disposable PostgreSQL database. */
@EnabledIfSystemProperty(named = "examguard.test.jdbcUrl", matches = ".+")
class ExamDistributionPostgresTest {
    private static final String TEACHER = "teacher";
    private static final String AUDITOR = "auditor";
    private static final String AMAL = "amal";
    private static final String SAMI = "sami";
    private static final Instant OPENS = Instant.parse("2031-02-03T10:00:00Z");
    private static final Instant CLOSES = OPENS.plusSeconds(7200);
    private static final Instant EXAM = CLOSES.plusSeconds(3600);
    private static final String KEY_PASSWORD_ENV = "EXAMGUARD_TEST_KEYSTORE_PASSWORD";
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1", "[::1]");

    @TempDir
    Path workDir;

    private PGSimpleDataSource dataSource;
    private Path keystore;
    private String keyPassword;

    @BeforeEach
    void prepareFixture() throws Exception {
        dataSource = new PGSimpleDataSource();
        dataSource.setURL(System.getProperty("examguard.test.jdbcUrl"));
        assertTrue(LOOPBACK_HOSTS.containsAll(List.of(dataSource.getServerNames())),
                "La base PostgreSQL jetable doit etre locale.");
        dataSource.setUser(System.getenv().getOrDefault("EXAMGUARD_TEST_DB_USER", "postgres"));
        dataSource.setPassword(System.getenv("EXAMGUARD_TEST_DB_PASSWORD"));
        dataSource.setConnectTimeout(5);
        dataSource.setSocketTimeout(30);

        keystore = workDir.resolve("distribution.p12");
        keyPassword = UUID.randomUUID().toString();
        keytool("-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", "examguard-pdf-v1");
        keytool("-genkeypair", "-keyalg", "Ed25519", "-dname", "CN=ExamGuard Test", "-alias", "examguard-proof-v1");
        keytool("-genkeypair", "-keyalg", "Ed25519", "-dname", "CN=Manifest Test", "-alias", "examguard-manifest-v1");
    }

    @Test
    void publishedCopiesKeepTheirProofsAndDownloadStateAfterRestart() throws Exception {
        TenantId tenant = uniqueTenant();
        TenantId otherTenant = uniqueTenant();
        seedAccount(tenant, AMAL, Roles.RESPONSABLE_EXAMEN, true);
        seedAccount(tenant, SAMI, Roles.RESPONSABLE_EXAMEN, true);
        ExamDistributionService beforeOpen = serviceAt(OPENS.minusSeconds(60));
        UUID session = createSession(beforeOpen, tenant);
        assertEquals(TEACHER, beforeOpen.get(tenant, TEACHER, session).teacher());
        assertStatus(404, () -> beforeOpen.get(tenant, "other-teacher", session));
        assertStatus(404, () -> beforeOpen.get(otherTenant, TEACHER, session));
        assertStatus(409, () -> beforeOpen.publish(tenant, TEACHER, session, List.of(AMAL)));

        byte[] original = samplePdf();
        var first = beforeOpen.upload(tenant, TEACHER, session, readSource(original));
        assertEquals(1, first.number());
        assertEquals(DistributionProtection.sha256(original), first.sha256());
        assertEquals(PdfFingerprint.textSha256(original).orElseThrow(), first.textSha256());
        assertEquals(first.id(), beforeOpen.upload(tenant, TEACHER, session, readSource(original)).id());
        var second = beforeOpen.upload(tenant, TEACHER, session, readSource(resave(original, "Sujet final")));
        assertEquals(2, second.number());
        assertNotEquals(first.id(), second.id());
        assertEquals(first.textSha256(), second.textSha256());

        assertPublicationRejectsIneligibleRecipients(beforeOpen, tenant, otherTenant, session);
        var published = beforeOpen.publish(tenant, TEACHER, session, List.of(AMAL, SAMI));
        assertEquals(2, published.size());
        disableAccount(tenant, SAMI);
        var retried = beforeOpen.publish(tenant, TEACHER, session, List.of(SAMI, AMAL));
        assertEquals(Set.copyOf(published), Set.copyOf(retried));
        assertStatus(409, () -> beforeOpen.publish(tenant, TEACHER, session, List.of(AMAL)));
        assertStatus(409, () -> beforeOpen.upload(tenant, TEACHER, session, readSource(original)));

        UUID amalCopy = copyFor(published, AMAL);
        UUID samiCopy = copyFor(published, SAMI);
        var upcoming = beforeOpen.listMyCopies(tenant, AMAL, 25, null).copies().getFirst();
        assertEquals(amalCopy, upcoming.copyId());
        assertEquals(session, upcoming.sessionId());
        assertEquals("Examen de test", upcoming.title());
        assertEquals("Mathematiques", upcoming.subject());
        assertEquals(EXAM, upcoming.examAt());
        assertEquals(OPENS, upcoming.opensAt());
        assertEquals(CLOSES, upcoming.closesAt());
        assertEquals(CopyAvailability.UPCOMING, upcoming.availability());
        assertStatus(404, () -> beforeOpen.download(tenant, amalCopy, AMAL));

        ExamDistributionService opened = serviceAt(OPENS);
        var available = opened.listMyCopies(tenant, AMAL, 25, null).copies().getFirst();
        assertEquals(CopyAvailability.AVAILABLE, available.availability());
        assertEquals(3, available.remainingDownloads());
        assertStatus(404, () -> opened.download(tenant, amalCopy, SAMI));
        assertStatus(404, () -> opened.download(otherTenant, amalCopy, AMAL));
        var firstDownload = opened.download(tenant, amalCopy, AMAL);
        var markingKey = protection().markingKey(tenant, 1);
        assertEquals(WatermarkCode.derive(markingKey, session),
                PdfWatermark.detect(firstDownload.pdf(), markingKey).orElseThrow().code());

        ExamDistributionService restarted = serviceAt(OPENS.plusSeconds(60));
        assertNotNull(restarted.get(tenant, TEACHER, session).publishedAt());
        var afterDownload = restarted.listMyCopies(tenant, AMAL, 25, null);
        assertEquals(2, afterDownload.copies().getFirst().remainingDownloads());
        assertEquals(afterDownload, restarted.listMyCopies(tenant, AMAL, 25, null));
        var manifest = restarted.verifySeal(tenant, AUDITOR, firstDownload.pdf()).orElseThrow();
        assertEquals(amalCopy, manifest.copyId());
        assertEquals(session, manifest.examId());
        assertEquals(second.sha256(), manifest.originalSha256());
        assertEquals(OPENS.minusSeconds(60).getEpochSecond(), manifest.issuedAt());
        assertTrue(restarted.verifySeal(otherTenant, AUDITOR, firstDownload.pdf()).isEmpty());
        assertTrue(restarted.verifySeal(tenant, AUDITOR, original).isEmpty());
        var png = tn.supcom.examguard.marking.seal.PngSeal.encode(
                tn.supcom.examguard.marking.seal.PdfSeal.extract(firstDownload.pdf()).orElseThrow());
        assertEquals(manifest, restarted.verifySealPng(tenant, AUDITOR, png, session).orElseThrow());
        assertTrue(restarted.verifySealPng(tenant, AUDITOR, png, UUID.randomUUID()).isEmpty());
        // The original text still selects the session if the header has disappeared.
        var noHeader = replaceImage(firstDownload.pdf(), 1600, null);
        assertTrue(restarted.identifyExam(tenant, AUDITOR, noHeader).isEmpty());
        assertEquals(manifest, restarted.verifySeal(tenant, AUDITOR, noHeader).orElseThrow());
        var otherPdf = protection().read(tenant, samiCopy, 1);
        assertEquals(samiCopy, restarted.verifySeal(tenant, AUDITOR, otherPdf).orElseThrow().copyId());
        var transplanted = replaceImage(firstDownload.pdf(), 256, otherPdf);
        assertTrue(restarted.verifySeal(tenant, AUDITOR, transplanted).isEmpty());
        assertTrue(restarted.verifySeal(tenant, AUDITOR, replaceImage(firstDownload.pdf(), 256, null)).isEmpty());
        var hint = restarted.identifyExam(tenant, AUDITOR, firstDownload.pdf()).orElseThrow();
        assertEquals(session, hint.sessionId());
        assertTrue(hint.agreement() > 0.5 && hint.agreement() <= 1);
        assertTrue(restarted.identifyExam(otherTenant, AUDITOR, firstDownload.pdf()).isEmpty());
        assertTrue(restarted.identifyExam(tenant, AUDITOR, original).isEmpty());
        assertTrue(restarted.identifyExam(tenant, AUDITOR,
                PdfWatermark.embed(original, markingKey, UUID.randomUUID())).isEmpty());
        try (var input = Loader.loadPDF(firstDownload.pdf()); var single = new PDDocument();
             var bytes = new ByteArrayOutputStream()) {
            single.importPage(input.getPage(0));
            single.save(bytes);
            assertEquals(session, restarted.identifyExam(tenant, AUDITOR, bytes.toByteArray()).orElseThrow().sessionId());
        }
        keytool("-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", "examguard-pdf-v2");
        keytool("-genkeypair", "-keyalg", "Ed25519", "-dname", "CN=ExamGuard Test", "-alias", "examguard-proof-v2");
        var rotated = new ExamDistributionService(dataSource,
                new DistributionProtection(workDir.resolve("documents"), keystore, keyPassword.toCharArray(), 2),
                Clock.fixed(OPENS.plusSeconds(90), ZoneOffset.UTC));
        assertEquals(manifest, rotated.verifySeal(tenant, AUDITOR, firstDownload.pdf()).orElseThrow());
        assertEquals(hint, rotated.identifyExam(tenant, AUDITOR, firstDownload.pdf()).orElseThrow());
        var secondDownload = restarted.download(tenant, amalCopy, AMAL);
        var thirdDownload = restarted.download(tenant, amalCopy, AMAL);
        assertArrayEquals(firstDownload.pdf(), secondDownload.pdf());
        assertArrayEquals(firstDownload.pdf(), thirdDownload.pdf());
        var exhausted = restarted.listMyCopies(tenant, AMAL, 25, null).copies().getFirst();
        assertEquals(CopyAvailability.DOWNLOAD_LIMIT, exhausted.availability());
        assertEquals(0, exhausted.remainingDownloads());
        assertStatus(429, () -> restarted.download(tenant, amalCopy, AMAL));
        assertEquals(Verdict.VALID, restarted.verify(tenant, amalCopy, AUDITOR, firstDownload.pdf()));
        assertEquals(Verdict.HASH_MISMATCH, restarted.verify(tenant, amalCopy, AUDITOR, original));
        assertEquals(new Identification(amalCopy, Evidence.EXACT_MATCH),
                restarted.identify(tenant, AUDITOR, firstDownload.pdf()).orElseThrow());
        byte[] transformed = resave(firstDownload.pdf(), "Copie enregistree pour audit");
        assertEquals(manifest, restarted.verifySeal(tenant, AUDITOR, transformed).orElseThrow());
        assertEquals(new Identification(amalCopy, Evidence.FINGERPRINT_HINT),
                restarted.identify(tenant, AUDITOR, transformed).orElseThrow());
        assertStatus(404, () -> restarted.verify(otherTenant, amalCopy, AUDITOR, firstDownload.pdf()));
        assertTrue(restarted.identify(otherTenant, AUDITOR, transformed).isEmpty());

        ExamDistributionService afterClose = serviceAt(CLOSES);
        assertEquals(CopyAvailability.CLOSED,
                afterClose.listMyCopies(tenant, SAMI, 25, null).copies().getFirst().availability());
        assertStatus(404, () -> afterClose.download(tenant, samiCopy, SAMI));
        restarted.revoke(tenant, TEACHER, session);
        assertNotNull(restarted.get(tenant, TEACHER, session).revokedAt());
        assertEquals(CopyAvailability.REVOKED,
                restarted.listMyCopies(tenant, SAMI, 25, null).copies().getFirst().availability());
        assertStatus(404, () -> restarted.download(tenant, samiCopy, SAMI));

        assertReceipts(tenant, amalCopy, firstDownload.pdf(),
                Set.of(firstDownload.receiptId(), secondDownload.receiptId(), thirdDownload.receiptId()));
        assertAuditChain(tenant, Set.of("SESSION_CREATED", "SOURCE_UPLOADED", "DISTRIBUTION_PUBLISHED",
                "DOWNLOAD_DENIED", "COPY_DOWNLOADED", "COPY_VERIFIED", "COPY_IDENTIFIED", "EXAM_WATERMARK_CHECKED", "SEAL_CHECKED",
                "DISTRIBUTION_REVOKED"));
    }

    @Test
    void assignedCopyPagesStayWithinTheOfficersPublishedSessions() throws Exception {
        TenantId tenant = uniqueTenant();
        TenantId otherTenant = uniqueTenant();
        UUID highTie = UUID.fromString("f0000000-0000-0000-0000-000000000000");
        UUID lowTie = UUID.fromString("10000000-0000-0000-0000-000000000000");
        UUID olderCopy = UUID.fromString("e0000000-0000-0000-0000-000000000000");
        UUID samiCopy = UUID.randomUUID();
        UUID foreignCopy = UUID.randomUUID();
        UUID draftCopy = UUID.randomUUID();
        Instant publishedAt = OPENS.minusSeconds(60);
        try (var connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            seedAssignedCopy(connection, tenant, AMAL, lowTie, EXAM, publishedAt);
            seedAssignedCopy(connection, tenant, AMAL, olderCopy, EXAM.minusSeconds(60), publishedAt);
            seedAssignedCopy(connection, tenant, AMAL, highTie, EXAM, publishedAt);
            seedAssignedCopy(connection, tenant, SAMI, samiCopy, EXAM.plusSeconds(60), publishedAt);
            seedAssignedCopy(connection, otherTenant, AMAL, foreignCopy, EXAM.plusSeconds(60), publishedAt);
            seedAssignedCopy(connection, tenant, AMAL, draftCopy, EXAM.plusSeconds(60), null);
            connection.commit();
        }

        var service = serviceAt(OPENS);
        var first = service.listMyCopies(tenant, AMAL, 1, null);
        assertEquals(List.of(highTie), first.copies().stream().map(CopySummary::copyId).toList());
        assertEquals(highTie, first.nextCursor());

        var last = service.listMyCopies(tenant, AMAL, 2, first.nextCursor());
        assertEquals(List.of(lowTie, olderCopy), last.copies().stream().map(CopySummary::copyId).toList());
        assertNull(last.nextCursor());
        assertTrue(service.listMyCopies(tenant, AMAL, 2, olderCopy).copies().isEmpty());

        assertEquals(List.of(samiCopy), service.listMyCopies(tenant, SAMI, 25, null).copies()
                .stream().map(CopySummary::copyId).toList());
        assertEquals(List.of(foreignCopy), service.listMyCopies(otherTenant, AMAL, 25, null).copies()
                .stream().map(CopySummary::copyId).toList());
        assertTrue(service.listMyCopies(tenant, "unassigned-officer", 25, null).copies().isEmpty());
        for (UUID unusableCursor : List.of(samiCopy, foreignCopy, draftCopy, UUID.randomUUID())) {
            var page = service.listMyCopies(tenant, AMAL, 25, unusableCursor);
            assertTrue(page.copies().isEmpty());
            assertNull(page.nextCursor());
        }
    }

    @Test
    void concurrentDownloadsCannotExceedTheCopyQuota() throws Exception {
        TenantId tenant = uniqueTenant();
        seedAccount(tenant, AMAL, Roles.RESPONSABLE_EXAMEN, true);
        ExamDistributionService service = serviceAt(OPENS);
        UUID session = createSession(service, tenant);
        service.upload(tenant, TEACHER, session, readSource(samplePdf()));
        UUID copy = copyFor(service.publish(tenant, TEACHER, session, List.of(AMAL)), AMAL);

        int requests = 6;
        var barrier = new CyclicBarrier(requests);
        List<Callable<Integer>> attempts = new ArrayList<>();
        for (int index = 0; index < requests; index++) {
            attempts.add(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                try {
                    service.download(tenant, copy, AMAL);
                    return 200;
                } catch (DistributionException failure) {
                    return failure.status();
                }
            });
        }

        try (var pool = Executors.newFixedThreadPool(requests)) {
            List<Future<Integer>> results = pool.invokeAll(attempts, 30, TimeUnit.SECONDS);
            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> result : results) {
                statuses.add(result.get());
            }
            assertEquals(3, Collections.frequency(statuses, 200));
            assertEquals(3, Collections.frequency(statuses, 429));
        }
    }

    private void assertPublicationRejectsIneligibleRecipients(ExamDistributionService service, TenantId tenant,
                                                               TenantId otherTenant, UUID session) throws Exception {
        String disabled = "disabled-officer";
        String foreign = "foreign-" + UUID.randomUUID().toString().substring(0, 8);
        seedAccount(tenant, AUDITOR, Roles.AUDITEUR, true);
        seedAccount(tenant, disabled, Roles.RESPONSABLE_EXAMEN, false);
        seedAccount(otherTenant, foreign, Roles.RESPONSABLE_EXAMEN, true);

        List<Path> sources = storedDocuments();
        for (String ineligible : List.of(AUDITOR, disabled, foreign, "amla", "Amal")) {
            var failure = assertThrows(DistributionException.class,
                    () -> service.publish(tenant, TEACHER, session, List.of(AMAL, ineligible)));
            assertEquals(400, failure.status());
            assertEquals("INVALID_RECIPIENTS", failure.code());
        }
        assertNull(service.get(tenant, TEACHER, session).publishedAt());
        assertEquals(0, countCopies(tenant, session));
        assertEquals(sources, storedDocuments());
    }

    private static void seedAssignedCopy(Connection connection, TenantId tenant, String recipient, UUID copyId,
                                         Instant examAt, Instant publishedAt) throws SQLException {
        UUID sessionId = UUID.randomUUID();
        UUID versionId = UUID.randomUUID();
        String digest = "ab".repeat(32);
        DistributionRepository.insertSession(connection, tenant,
                new DistributionRepository.Session(sessionId, TEACHER, "Examen de test", "Mathematiques",
                        examAt, OPENS, CLOSES, publishedAt, null));
        DistributionRepository.insertVersion(connection, tenant,
                new DistributionRepository.Version(versionId, sessionId, 1, digest, digest, 1));
        DistributionRepository.insertCopy(connection, tenant,
                new DistributionRepository.Copy(copyId, sessionId, versionId, recipient, digest, new byte[64], 1, 0));
    }

    private void seedAccount(TenantId tenant, String username, String role, boolean enabled) throws Exception {
        char[] password = UUID.randomUUID().toString().toCharArray();
        String phc = Argon2idHasher.hash(ClientPasswordHash.decode(ClientPasswordHash.of(password)));
        try (var connection = dataSource.getConnection();
             var statement = connection.prepareStatement("""
                     INSERT INTO examguard.iam_accounts (tenant, username, password_hash, role, enabled)
                     VALUES (?, ?, ?, ?, ?)
                     """)) {
            statement.setString(1, tenant.value());
            statement.setString(2, username);
            statement.setString(3, phc);
            statement.setString(4, role);
            statement.setBoolean(5, enabled);
            assertEquals(1, statement.executeUpdate());
        }
    }

    private void disableAccount(TenantId tenant, String username) throws Exception {
        try (var connection = dataSource.getConnection();
             var statement = connection.prepareStatement("""
                     UPDATE examguard.iam_accounts SET enabled = false WHERE tenant = ? AND username = ?
                     """)) {
            statement.setString(1, tenant.value());
            statement.setString(2, username);
            assertEquals(1, statement.executeUpdate());
        }
    }

    private List<Path> storedDocuments() throws IOException {
        try (var files = Files.list(workDir.resolve("documents"))) {
            return files.sorted().toList();
        }
    }

    private long countCopies(TenantId tenant, UUID session) throws Exception {
        try (var connection = dataSource.getConnection();
             var statement = connection.prepareStatement("""
                     SELECT count(*) FROM examguard.exam_copies WHERE tenant = ? AND session_id = ?
                     """)) {
            statement.setString(1, tenant.value());
            statement.setObject(2, session);
            try (var rows = statement.executeQuery()) {
                assertTrue(rows.next());
                return rows.getLong(1);
            }
        }
    }

    private void assertReceipts(TenantId tenant, UUID copy, byte[] pdf, Set<UUID> expectedIds) throws Exception {
        var protection = protection();
        String hash = DistributionProtection.sha256(pdf);
        Set<UUID> receivedIds = new HashSet<>();
        try (var connection = dataSource.getConnection();
             var statement = connection.prepareStatement("""
                     SELECT id, recipient, downloaded_at, key_version, signature
                     FROM examguard.download_receipts WHERE tenant = ? AND copy_id = ?
                     """)) {
            statement.setString(1, tenant.value());
            statement.setObject(2, copy);
            try (var rows = statement.executeQuery()) {
                while (rows.next()) {
                    UUID id = rows.getObject("id", UUID.class);
                    assertTrue(receivedIds.add(id));
                    assertEquals(AMAL, rows.getString("recipient"));
                    assertEquals(1, rows.getInt("key_version"));
                    Instant time = rows.getObject("downloaded_at", OffsetDateTime.class).toInstant();
                    assertArrayEquals(protection.signReceipt(tenant, id, copy, AMAL, time, hash),
                            rows.getBytes("signature"));
                }
            }
        }
        assertEquals(expectedIds, receivedIds);
    }

    private void assertAuditChain(TenantId tenant, Set<String> expectedActions) throws Exception {
        Set<String> actions = new HashSet<>();
        byte[] previous = null;
        long event = 1;
        try (var connection = dataSource.getConnection();
             var statement = connection.prepareStatement("""
                     SELECT event_no, action, previous_hash, event_hash
                     FROM examguard.audit_events WHERE tenant = ? ORDER BY event_no
                     """)) {
            statement.setString(1, tenant.value());
            try (var rows = statement.executeQuery()) {
                while (rows.next()) {
                    assertEquals(event++, rows.getLong("event_no"));
                    assertArrayEquals(previous, rows.getBytes("previous_hash"));
                    previous = rows.getBytes("event_hash");
                    assertEquals(32, previous.length);
                    actions.add(rows.getString("action"));
                }
            }
        }
        assertTrue(actions.containsAll(expectedActions), () -> "Actions journalisees : " + actions);
    }

    private ExamDistributionService serviceAt(Instant instant) throws Exception {
        return new ExamDistributionService(dataSource, protection(), Clock.fixed(instant, ZoneOffset.UTC));
    }

    private DistributionProtection protection() throws Exception {
        return new DistributionProtection(workDir.resolve("documents"), keystore, keyPassword.toCharArray(), 1);
    }

    private static UUID createSession(ExamDistributionService service, TenantId tenant) {
        return service.create(tenant, TEACHER, "Examen de test", "Mathematiques", EXAM, OPENS, CLOSES).id();
    }

    private static UUID copyFor(List<ExamDistributionService.PublishedCopy> copies, String recipient) {
        return copies.stream().filter(copy -> recipient.equals(copy.recipientId())).findFirst().orElseThrow().copyId();
    }

    private static TenantId uniqueTenant() {
        return TenantId.of("it-" + UUID.randomUUID().toString().replace("-", "").substring(0, 24));
    }

    private static void assertStatus(int expected, Executable operation) {
        assertEquals(expected, assertThrows(DistributionException.class, operation).status());
    }

    private void keytool(String... args) throws Exception {
        String executable = System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool";
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", executable).toString()));
        command.addAll(List.of(args));
        command.addAll(List.of("-storetype", "PKCS12", "-keystore", keystore.toString(),
                "-storepass:env", KEY_PASSWORD_ENV, "-keypass:env", KEY_PASSWORD_ENV, "-noprompt"));
        Path log = workDir.resolve(args[0].substring(1) + ".log");
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile());
        builder.environment().put(KEY_PASSWORD_ENV, keyPassword);
        Process process = builder.start();
        process.getOutputStream().close();
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("keytool a depasse le delai de demarrage");
        }
        assertEquals(0, process.exitValue(), new String(Files.readAllBytes(log), StandardCharsets.UTF_8));
    }

    private static ExamPdfInput.Source readSource(byte[] pdf) {
        return ExamPdfInput.readSource(new ByteArrayInputStream(pdf));
    }

    private static byte[] samplePdf() throws IOException {
        try (var pdf = new PDDocument(); var bytes = new ByteArrayOutputStream()) {
            var font = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
            for (int page = 0; page < 4; page++) {
                var sheet = new PDPage();
                pdf.addPage(sheet);
                try (var content = new PDPageContentStream(pdf, sheet)) {
                    content.beginText();
                    content.setFont(font, 11);
                    content.setLeading(18);
                    content.newLineAtOffset(45, 700);
                    for (int line = 0; line < 8; line++) {
                        content.showText("Question " + (page * 8 + line + 1)
                                + " all answers should explain your reasoning in clear steps for this written exam.");
                        content.newLine();
                    }
                    content.endText();
                }
            }
            pdf.save(bytes);
            return bytes.toByteArray();
        }
    }

    private static byte[] replaceImage(byte[] pdf, int width, byte[] donor) throws IOException {
        try (var doc = Loader.loadPDF(pdf);
             var output = new ByteArrayOutputStream()) {
            for (var page : doc.getPages()) {
                var resources = page.getResources();
                for (var name : resources.getXObjectNames()) {
                    if (resources.getXObject(name) instanceof PDImageXObject image
                            && image.getWidth() == width && image.getHeight() > 48) {
                        var blank = new java.awt.image.BufferedImage(10, 10, java.awt.image.BufferedImage.TYPE_INT_RGB);
                        var replacement = donor == null ? blank :
                                tn.supcom.examguard.marking.seal.PdfSeal.extract(donor).orElseThrow();
                        resources.put(name, org.apache.pdfbox.pdmodel.graphics.image.LosslessFactory
                                .createFromImage(doc, replacement));
                    }
                }
            }
            doc.save(output);
            return output.toByteArray();
        }
    }

    private static byte[] resave(byte[] pdf, String title) throws IOException {
        try (var document = Loader.loadPDF(pdf); var bytes = new ByteArrayOutputStream()) {
            document.getDocumentInformation().setTitle(title);
            document.save(bytes);
            return bytes.toByteArray();
        }
    }
}
