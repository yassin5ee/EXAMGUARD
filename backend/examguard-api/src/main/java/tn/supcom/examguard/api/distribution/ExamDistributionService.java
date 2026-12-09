package tn.supcom.examguard.api.distribution;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.examguard.api.copies.ExamCopyStore.Evidence;
import tn.supcom.examguard.api.copies.ExamCopyStore.Identification;
import tn.supcom.examguard.api.copies.ExamCopyStore.Verdict;
import tn.supcom.examguard.api.copies.ExamPdfInput;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;
import tn.supcom.examguard.marking.seal.PdfSeal;
import tn.supcom.examguard.marking.seal.PngSeal;
import tn.supcom.examguard.marking.seal.SealManifest;
import tn.supcom.examguard.marking.watermark.ExamWatermark;
import tn.supcom.examguard.marking.watermark.PdfWatermark;
import tn.supcom.examguard.marking.watermark.WatermarkCode;

import javax.crypto.SecretKey;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.sql.DataSource;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Coordinates tenant-scoped distribution operations and their database transactions. */
@ApplicationScoped
public class ExamDistributionService {
    private static final Logger LOGGER = Logger.getLogger(ExamDistributionService.class.getName());
    private static final String FILES_PROPERTY = "examguard.distribution.files";
    private static final String KEYSTORE_PROPERTY = "examguard.distribution.keystore";
    private static final String PASSWORD_ENV = "EXAMGUARD_DISTRIBUTION_KEYSTORE_PASSWORD";
    private static final int MAX_DOWNLOADS = 3;
    private static final int MAX_COPY_PAGE_SIZE = 100;
    private static final int MAX_RECIPIENTS = 50;
    private static final int MAX_MATCHING_VERSIONS = 128;
    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9_.@-]{1,128}");

    private final Clock clock;
    private volatile Resources resources;

    public ExamDistributionService() {
        clock = Clock.systemUTC();
    }

    ExamDistributionService(DataSource dataSource, DistributionProtection protection, Clock clock) {
        this.clock = Objects.requireNonNull(clock);
        resources = new Resources(dataSource, protection);
    }

    public boolean isConfigured() {
        return resources != null || System.getProperty(KEYSTORE_PROPERTY) != null
                || System.getProperty(FILES_PROPERTY) != null;
    }

    DistributionRepository.Session create(TenantId tenant, String teacher, String title, String subject,
                                          Instant examAt, Instant opensAt, Instant closesAt) {
        Instant start = opensAt.truncatedTo(ChronoUnit.MICROS);
        Instant end = closesAt.truncatedTo(ChronoUnit.MICROS);
        if (!start.isBefore(end)) {
            throw new DistributionException(400, "INVALID_WINDOW", "La cloture doit suivre l'ouverture.");
        }
        var session = new DistributionRepository.Session(UUID.randomUUID(), teacher,
                checkedLabel(title, 200), checkedLabel(subject, 120), examAt.truncatedTo(ChronoUnit.MICROS),
                start, end, null, null);
        return transaction(tx -> {
            DistributionRepository.insertSession(tx.connection, tenant, session);
            audit(tx, tenant, "SESSION_CREATED", teacher, session.id(), "OK");
            return session;
        });
    }

    DistributionRepository.Session get(TenantId tenant, String teacher, UUID sessionId) {
        return transaction(tx -> DistributionRepository.findSession(tx.connection, tenant, sessionId, teacher, false)
                .orElseThrow(ExamDistributionService::notFound));
    }

    DistributionRepository.Version upload(TenantId tenant, String teacher, UUID sessionId, ExamPdfInput.Source source) {
        String originalHash = DistributionProtection.sha256(source.bytes());
        return transaction(tx -> {
            var session = lockSession(tx, tenant, teacher, sessionId);
            if (session.publishedAt() != null) {
                throw new DistributionException(409, "SESSION_PUBLISHED", "Cette distribution est deja publiee.");
            }

            var previous = DistributionRepository.latestVersion(tx.connection, tenant, sessionId);
            if (previous.isPresent() && previous.get().sha256().equals(originalHash)) {
                return previous.get();
            }
            int number = previous.map(value -> value.number() + 1).orElse(1);
            var version = new DistributionRepository.Version(UUID.randomUUID(), sessionId, number,
                    originalHash, source.textSha256(), tx.protection.currentVersion());
            tx.stage(tenant, version.id(), source.bytes());
            DistributionRepository.insertVersion(tx.connection, tenant, version);
            audit(tx, tenant, "SOURCE_UPLOADED", teacher, version.id(), "OK");
            return version;
        });
    }

    List<PublishedCopy> publish(TenantId tenant, String teacher, UUID sessionId, List<String> recipientIds) {
        List<String> recipients = List.copyOf(recipientIds);
        if (recipients.isEmpty() || recipients.size() > MAX_RECIPIENTS
                || recipients.stream().anyMatch(recipient -> !USERNAME.matcher(recipient).matches())
                || new HashSet<>(recipients).size() != recipients.size()) {
            throw invalidRecipients();
        }

        return transaction(tx -> {
            var session = lockSession(tx, tenant, teacher, sessionId);
            var source = DistributionRepository.latestVersion(tx.connection, tenant, sessionId)
                    .orElseThrow(() -> new DistributionException(409, "SOURCE_REQUIRED", "Deposez d'abord un sujet."));
            if (session.publishedAt() != null) {
                return publishedCopies(tx, tenant, session, source, recipients);
            }
            if (!now().isBefore(session.closesAt())) {
                throw new DistributionException(409, "WINDOW_CLOSED", "La distribution est cloturee.");
            }
            if (!DistributionRepository.recipientsAreEligible(tx.connection, tenant, recipients)) {
                throw invalidRecipients();
            }

            byte[] original = tx.protection.read(tenant, source.id(), source.keyVersion());
            DistributionProtection.CopyMarker marker;
            try {
                marker = tx.protection.prepareMarking(tenant, sessionId, source.id(), original, source.sha256());
            } catch (IOException e) {
                throw unmarkable();
            }
            List<PublishedCopy> copies = new ArrayList<>(recipients.size());
            for (String recipient : recipients) {
                UUID copyId = UUID.randomUUID();
                byte[] marked;
                try {
                    marked = marker.mark(copyId, now());
                } catch (IOException e) {
                    throw unmarkable();
                }
                if (marked.length > PdfFingerprint.MAX_PDF_BYTES) {
                    throw unmarkable();
                }
                String hash = DistributionProtection.sha256(marked);
                byte[] signature = tx.protection.signCopy(tenant, source.id(), copyId, recipient, source.sha256(), hash);
                tx.stage(tenant, copyId, marked);
                DistributionRepository.insertCopy(tx.connection, tenant, new DistributionRepository.Copy(copyId,
                        sessionId, source.id(), recipient, hash, signature, tx.protection.currentVersion(), 0));
                copies.add(new PublishedCopy(copyId, recipient));
            }
            Instant publishedAt = now();
            if (!publishedAt.isBefore(session.closesAt())) {
                throw new DistributionException(409, "WINDOW_CLOSED", "La distribution est cloturee.");
            }
            DistributionRepository.markPublished(tx.connection, tenant, sessionId, publishedAt);
            audit(tx, tenant, "DISTRIBUTION_PUBLISHED", teacher, sessionId, "OK");
            return List.copyOf(copies);
        });
    }

    void revoke(TenantId tenant, String teacher, UUID sessionId) {
        transaction(tx -> {
            var session = lockSession(tx, tenant, teacher, sessionId);
            if (session.revokedAt() != null) {
                return null;
            }
            Instant revokedAt = now();
            if (session.publishedAt() == null || !revokedAt.isBefore(session.closesAt())) {
                throw new DistributionException(409, "NOT_REVOCABLE", "Cette distribution ne peut pas etre revoquee.");
            }
            DistributionRepository.markRevoked(tx.connection, tenant, sessionId, revokedAt);
            audit(tx, tenant, "DISTRIBUTION_REVOKED", teacher, sessionId, "OK");
            return null;
        });
    }

    public CopyPage listMyCopies(TenantId tenant, String recipient, int limit, UUID after) {
        if (limit < 1 || limit > MAX_COPY_PAGE_SIZE) {
            throw new DistributionException(400, "INVALID_PAGE_SIZE", "La limite doit etre comprise entre 1 et 100.");
        }
        return transaction(tx -> {
            var rows = DistributionRepository.listAssignedCopies(tx.connection, tenant, recipient, limit + 1, after);
            Instant listedAt = now();
            List<CopySummary> copies = rows.stream().limit(limit).map(row -> {
                var session = row.session();
                return new CopySummary(row.copyId(), session.id(), session.title(), session.subject(), session.examAt(),
                        session.opensAt(), session.closesAt(), availability(session, row.downloadCount(), listedAt),
                        MAX_DOWNLOADS - row.downloadCount());
            }).toList();
            UUID nextCursor = rows.size() > limit ? copies.getLast().copyId() : null;
            return new CopyPage(copies, nextCursor);
        });
    }

    public Download download(TenantId tenant, UUID copyId, String recipient) {
        DownloadDecision decision = transaction(tx -> {
            var candidate = DistributionRepository.lockDownload(tx.connection, tenant, copyId, recipient);
            if (candidate.isEmpty()) {
                audit(tx, tenant, "DOWNLOAD_DENIED", recipient, copyId, "NOT_FOUND");
                return DownloadDecision.denied(notFound());
            }
            var session = candidate.get().session();
            var evidence = candidate.get().evidence();
            var copy = evidence.copy();
            Instant downloadedAt = now();
            CopyAvailability status = availability(session, copy.downloadCount(), downloadedAt);
            if (status == CopyAvailability.DOWNLOAD_LIMIT) {
                audit(tx, tenant, "DOWNLOAD_DENIED", recipient, copyId, "LIMIT_REACHED");
                return DownloadDecision.denied(new DistributionException(429, "DOWNLOAD_LIMIT",
                        "Limite de telechargement atteinte."));
            }
            if (status != CopyAvailability.AVAILABLE) {
                audit(tx, tenant, "DOWNLOAD_DENIED", recipient, copyId, "UNAVAILABLE");
                return DownloadDecision.denied(notFound());
            }

            byte[] pdf = tx.protection.read(tenant, copyId, copy.keyVersion());
            if (!copy.sha256().equals(DistributionProtection.sha256(pdf)) || !verifyProof(tx, tenant, evidence)) {
                throw new GeneralSecurityException("Issued PDF integrity check failed");
            }
            UUID receiptId = UUID.randomUUID();
            byte[] signature = tx.protection.signReceipt(tenant, receiptId, copyId, recipient, downloadedAt, copy.sha256());
            DistributionRepository.recordDownload(tx.connection, tenant, copyId, receiptId, recipient,
                    downloadedAt, tx.protection.currentVersion(), signature);
            audit(tx, tenant, "COPY_DOWNLOADED", recipient, copyId, "OK");
            return new DownloadDecision(new Download(pdf, receiptId), null);
        });
        if (decision.error != null) {
            throw decision.error;
        }
        return decision.value;
    }

    private static CopyAvailability availability(DistributionRepository.Session session, int downloadCount, Instant at) {
        if (session.publishedAt() == null) {
            return CopyAvailability.UNPUBLISHED;
        }
        if (session.revokedAt() != null) {
            return CopyAvailability.REVOKED;
        }
        if (at.isBefore(session.opensAt())) {
            return CopyAvailability.UPCOMING;
        }
        if (!at.isBefore(session.closesAt())) {
            return CopyAvailability.CLOSED;
        }
        return downloadCount >= MAX_DOWNLOADS ? CopyAvailability.DOWNLOAD_LIMIT : CopyAvailability.AVAILABLE;
    }

    public Verdict verify(TenantId tenant, UUID copyId, String auditor, byte[] candidate) {
        String hash = DistributionProtection.sha256(candidate);
        Optional<Verdict> verified = transaction(tx -> {
            var evidence = DistributionRepository.findCopy(tx.connection, tenant, copyId);
            if (evidence.isEmpty()) {
                audit(tx, tenant, "VERIFY_DENIED", auditor, copyId, "NOT_FOUND");
                return Optional.empty();
            }
            Verdict result = verifyProof(tx, tenant, evidence.get())
                    ? (evidence.get().copy().sha256().equals(hash) ? Verdict.VALID : Verdict.HASH_MISMATCH)
                    : Verdict.INDETERMINATE;
            audit(tx, tenant, "COPY_VERIFIED", auditor, copyId, result.name());
            return Optional.of(result);
        });
        return verified.orElseThrow(ExamDistributionService::notFound);
    }

    public Optional<Identification> identify(TenantId tenant, String auditor, byte[] candidate) {
        String hash = DistributionProtection.sha256(candidate);
        return transaction(tx -> {
            var exact = DistributionRepository.findBySha256(tx.connection, tenant, hash);
            Optional<Identification> result;
            if (exact.isEmpty()) {
                result = findFingerprint(tx, tenant, candidate);
            } else {
                var match = exact.getFirst();
                result = exact.size() == 1 && verifyProof(tx, tenant, match)
                        ? Optional.of(new Identification(match.copy().id(), Evidence.EXACT_MATCH)) : Optional.empty();
            }
            audit(tx, tenant, "COPY_IDENTIFIED", auditor, result.map(Identification::copyId).orElse(null),
                    result.map(value -> value.evidence().name()).orElse("INDETERMINATE"));
            return result;
        });
    }

    public record ExamHint(UUID sessionId, double agreement) { }

    /** Separate exam-level evidence. A copied banner must never identify a recipient. */
    public Optional<ExamHint> identifyExam(TenantId tenant, String auditor, byte[] candidate) {
        return identifyExam(tenant, auditor, key -> PdfWatermark.scan(candidate, key));
    }

    public Optional<ExamHint> identifyBanner(TenantId tenant, String auditor, byte[] image) {
        var banner = ExamWatermark.readBanner(image);
        return identifyExam(tenant, auditor, key -> banner.isPresent()
                ? ExamWatermark.detect(banner.get(), key) : Optional.empty());
    }

    @FunctionalInterface
    private interface Detector {
        Optional<ExamWatermark.Detection> detect(SecretKey key) throws GeneralSecurityException, IOException;
    }

    private Optional<ExamHint> identifyExam(TenantId tenant, String auditor, Detector detector) {
        return transaction(tx -> {
            Optional<ExamHint> hint;
            try {
                hint = findWatermark(tx, tenant, detector);
            } catch (IOException conflict) {
                hint = Optional.empty();
            }
            audit(tx, tenant, "EXAM_WATERMARK_CHECKED", auditor, hint.map(ExamHint::sessionId).orElse(null),
                    hint.isPresent() ? "WATERMARK_HINT" : "INDETERMINATE");
            return hint;
        });
    }

    private static final int MAX_EXAMS = 4096;
    private static final int MAX_MARKING_KEYS = 8;

    private Optional<ExamHint> findWatermark(Transaction tx, TenantId tenant, Detector detector)
            throws SQLException, GeneralSecurityException, IOException {
        var exams = DistributionRepository.publishedExams(tx.connection, tenant, MAX_EXAMS + 1);
        if (exams.size() > MAX_EXAMS) throw new IOException("Exam search limit");
        var versions = exams.stream().map(DistributionRepository.PublishedExam::keyVersion).distinct().toList();
        if (versions.size() > MAX_MARKING_KEYS) throw new IOException("Key search limit");
        ExamHint found = null;
        for (int version : versions) {
            var key = tx.protection.markingKey(tenant, version);
            var mark = detector.detect(key);
            if (mark.isEmpty()) continue;
            if (found != null) throw new IOException("Multiple key versions matched");
            for (var exam : exams) {
                if (exam.keyVersion() == version && WatermarkCode.matches(key, exam.sessionId(), mark.get().code())) {
                    if (found != null) throw new IOException("Ambiguous watermark");
                    found = new ExamHint(exam.sessionId(), mark.get().agreement());
                }
            }
            if (found == null) throw new IOException("Unknown watermark");
        }
        return Optional.ofNullable(found);
    }

    /** The manifest attests its fields only. The detached PDF proof remains a separate check. */
    public Optional<SealManifest> verifySeal(TenantId tenant, String auditor, byte[] pdf) {
        return checkSeal(tenant, auditor, pdf, null);
    }

    public Optional<SealManifest> verifySealPng(TenantId tenant, String auditor, byte[] png, UUID sessionId) {
        return checkSeal(tenant, auditor, png, Objects.requireNonNull(sessionId));
    }

    private Optional<SealManifest> checkSeal(TenantId tenant, String auditor, byte[] input, UUID pngSession) {
        return transaction(tx -> {
            var result = findManifest(tx, tenant, input, pngSession);
            audit(tx, tenant, "SEAL_CHECKED", auditor, result.map(SealManifest::copyId).orElse(null),
                    result.isPresent() ? "MANIFEST_VALID" : "INDETERMINATE");
            return result;
        });
    }

    private Optional<SealManifest> findManifest(Transaction tx, TenantId tenant, byte[] input, UUID pngSession)
            throws SQLException, GeneralSecurityException, IOException {
        var image = pngSession == null ? PdfSeal.extract(input) : PngSeal.read(input);
        if (image.isEmpty()) return Optional.empty();
        UUID session = pngSession;
        if (session == null) {
            Optional<ExamHint> hint;
            try {
                hint = findWatermark(tx, tenant, key -> PdfWatermark.scan(input, key));
            } catch (IOException conflict) {
                return Optional.empty();
            }
            var text = PdfFingerprint.textSha256(input);
            var sources = text.isEmpty() ? List.<DistributionRepository.Version>of()
                    : DistributionRepository.findPublishedVersionsByText(tx.connection, tenant, text.get(),
                            MAX_MATCHING_VERSIONS + 1);
            if (sources.size() > MAX_MATCHING_VERSIONS) return Optional.empty();
            if (hint.isPresent()) {
                session = hint.get().sessionId();
                if (!sources.isEmpty() && sources.stream().noneMatch(v -> v.sessionId().equals(hint.get().sessionId()))) {
                    return Optional.empty();
                }
            } else if (sources.size() == 1) {
                session = sources.getFirst().sessionId();
            } else {
                return Optional.empty();
            }
        }
        var candidates = DistributionRepository.publishedEvidence(tx.connection, tenant, session, MAX_RECIPIENTS + 1);
        if (candidates.isEmpty() || candidates.size() > MAX_RECIPIENTS) return Optional.empty();
        SealManifest found = null;
        for (var evidence : candidates) {
            var copy = evidence.copy();
            var manifest = tx.protection.manifest(tenant, copy, image.get());
            if (manifest.isEmpty()) continue;
            var source = evidence.version();
            long expected = tx.protection.fingerprint(tenant, source.id(), copy.id(), copy.keyVersion());
            if (found != null || !manifest.get().originalSha256().equals(source.sha256())
                    || manifest.get().fingerprintId() != (expected >>> 16) || !verifyProof(tx, tenant, evidence)) {
                return Optional.empty();
            }
            if (pngSession == null) {
                byte[] original = tx.protection.read(tenant, source.id(), source.keyVersion());
                var fingerprint = PdfFingerprint.detect(original, input);
                if (fingerprint.isPresent() && fingerprint.get().code() != expected) return Optional.empty();
            }
            found = manifest.get();
        }
        return Optional.ofNullable(found);
    }

    private Optional<Identification> findFingerprint(Transaction tx, TenantId tenant, byte[] candidate)
            throws SQLException, IOException, GeneralSecurityException {
        var digest = PdfFingerprint.textSha256(candidate);
        if (digest.isEmpty()) {
            return Optional.empty();
        }
        var sources = DistributionRepository.findPublishedVersionsByText(tx.connection, tenant,
                digest.get(), MAX_MATCHING_VERSIONS + 1);
        if (sources.size() > MAX_MATCHING_VERSIONS) {
            return Optional.empty();
        }
        UUID found = null;
        for (var source : sources) {
            var detection = PdfFingerprint.detect(tx.protection.read(tenant, source.id(), source.keyVersion()), candidate);
            if (detection.isEmpty()) {
                continue;
            }
            for (var copy : DistributionRepository.findCopiesForVersion(tx.connection, tenant, source.id())) {
                long expected = tx.protection.fingerprint(tenant, source.id(), copy.id(), copy.keyVersion());
                if (expected == detection.get().code()) {
                    if (found != null || !verifyProof(tx, tenant, new DistributionRepository.Evidence(source, copy))) {
                        return Optional.empty();
                    }
                    found = copy.id();
                }
            }
        }
        return Optional.ofNullable(found).map(id -> new Identification(id, Evidence.FINGERPRINT_HINT));
    }

    private static boolean verifyProof(Transaction tx, TenantId tenant, DistributionRepository.Evidence evidence)
            throws GeneralSecurityException {
        var copy = evidence.copy();
        return tx.protection.verifyCopy(tenant, evidence.version().id(), copy.id(), copy.recipient(),
                evidence.version().sha256(), copy.sha256(), copy.keyVersion(), copy.signature());
    }

    private static List<PublishedCopy> publishedCopies(Transaction tx, TenantId tenant,
                                                       DistributionRepository.Session session,
                                                       DistributionRepository.Version source, List<String> recipients)
            throws SQLException {
        var previous = DistributionRepository.findCopiesForVersion(tx.connection, tenant, source.id());
        var existing = previous.stream().collect(Collectors.toMap(
                DistributionRepository.Copy::recipient, DistributionRepository.Copy::id));
        if (session.revokedAt() != null || !existing.keySet().equals(new HashSet<>(recipients))) {
            throw new DistributionException(409, "SESSION_PUBLISHED", "Cette distribution est deja publiee.");
        }
        return recipients.stream().map(recipient -> new PublishedCopy(existing.get(recipient), recipient)).toList();
    }

    private static DistributionRepository.Session lockSession(Transaction tx, TenantId tenant, String teacher, UUID id)
            throws SQLException {
        return DistributionRepository.findSession(tx.connection, tenant, id, teacher, true)
                .orElseThrow(ExamDistributionService::notFound);
    }

    private void audit(Transaction tx, TenantId tenant, String action, String actor, UUID id, String outcome)
            throws SQLException, GeneralSecurityException {
        DistributionRepository.appendAudit(tx.connection, tenant, action, tx.protection.auditActor(tenant, actor),
                id, now(), outcome);
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    private static String checkedLabel(String text, int limit) {
        if (text == null || text.isBlank() || text.length() > limit || text.chars().anyMatch(Character::isISOControl)) {
            throw new DistributionException(400, "INVALID_SESSION", "Intitule ou matiere invalide.");
        }
        return text.strip();
    }

    private static DistributionException notFound() {
        return new DistributionException(404, "NOT_FOUND", "Ressource introuvable.");
    }

    private static DistributionException unmarkable() {
        return new DistributionException(422, "PDF_NOT_MARKABLE", "Le sujet ne peut pas etre marque.");
    }

    private static DistributionException invalidRecipients() {
        return new DistributionException(400, "INVALID_RECIPIENTS", "Destinataires invalides.");
    }

    private <T> T transaction(Operation<T> operation) {
        Resources current = resources();
        try (Connection connection = current.dataSource.getConnection()) {
            connection.setAutoCommit(false);
            Transaction tx = new Transaction(connection, current.protection);
            T result;
            try {
                result = operation.run(tx);
            } catch (SQLException | IOException | GeneralSecurityException | RuntimeException failure) {
                tx.rollback(failure);
                throw failure;
            }
            // A failed commit can have an unknown outcome. Keep the encrypted files so a
            // committed row always retains its document. Only confirmed rollbacks remove them.
            connection.commit();
            return result;
        } catch (SQLException | IOException | GeneralSecurityException failure) {
            LOGGER.log(Level.WARNING, () -> "Operation de distribution indisponible : " + failure.getClass().getSimpleName());
            throw new DistributionException(503, "DISTRIBUTION_UNAVAILABLE", "Distribution temporairement indisponible.");
        }
    }

    private Resources resources() {
        Resources current = resources;
        return current == null ? initializeResources() : current;
    }

    private synchronized Resources initializeResources() {
        if (resources != null) {
            return resources;
        }
        String files = System.getProperty(FILES_PROPERTY);
        String keyStore = System.getProperty(KEYSTORE_PROPERTY);
        String password = System.getenv(PASSWORD_ENV);
        if (files == null || keyStore == null || password == null || password.isEmpty()) {
            throw new DistributionException(503, "DISTRIBUTION_UNAVAILABLE", "Distribution non configuree.");
        }

        char[] secret = password.toCharArray();
        try {
            String jndi = System.getProperty("examguard.distribution.datasource", "java:/jdbc/ExamGuardDS");
            int keyVersion = Integer.parseInt(System.getProperty("examguard.distribution.key-version", "1"));
            DataSource dataSource = InitialContext.doLookup(jndi);
            resources = new Resources(dataSource,
                    new DistributionProtection(Path.of(files), Path.of(keyStore), secret, keyVersion));
            return resources;
        } catch (NamingException | IOException | GeneralSecurityException | IllegalArgumentException | ClassCastException failure) {
            LOGGER.log(Level.WARNING, () -> "Configuration de distribution indisponible : " + failure.getClass().getSimpleName());
            throw new DistributionException(503, "DISTRIBUTION_UNAVAILABLE", "Distribution temporairement indisponible.");
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    private record Resources(DataSource dataSource, DistributionProtection protection) {
    }

    @FunctionalInterface
    private interface Operation<T> {
        T run(Transaction tx) throws SQLException, IOException, GeneralSecurityException;
    }

    private static final class Transaction {
        private final Connection connection;
        private final DistributionProtection protection;
        private final List<UUID> staged = new ArrayList<>();

        private Transaction(Connection connection, DistributionProtection protection) {
            this.connection = connection;
            this.protection = protection;
        }

        void stage(TenantId tenant, UUID id, byte[] pdf) throws IOException, GeneralSecurityException {
            protection.write(tenant, id, pdf);
            staged.add(id);
        }

        void rollback(Throwable failure) {
            try {
                connection.rollback();
            } catch (SQLException rollbackFailure) {
                failure.addSuppressed(rollbackFailure);
                return;
            }
            for (UUID id : staged) {
                try {
                    protection.discard(id);
                } catch (IOException cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                }
            }
        }
    }

    public record PublishedCopy(UUID copyId, String recipientId) {
    }

    public record CopyPage(List<CopySummary> copies, UUID nextCursor) {
    }

    public record CopySummary(UUID copyId, UUID sessionId, String title, String subject, Instant examAt,
                              Instant opensAt, Instant closesAt, CopyAvailability availability, int remainingDownloads) {
    }

    public enum CopyAvailability {
        UNPUBLISHED, UPCOMING, AVAILABLE, CLOSED, REVOKED, DOWNLOAD_LIMIT
    }

    public record Download(byte[] pdf, UUID receiptId) {
    }

    private record DownloadDecision(Download value, DistributionException error) {
        static DownloadDecision denied(DistributionException error) {
            return new DownloadDecision(null, error);
        }
    }
}
