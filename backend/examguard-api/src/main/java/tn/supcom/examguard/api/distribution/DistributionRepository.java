package tn.supcom.examguard.api.distribution;

import tn.supcom.examguard.domain.TenantId;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Transaction-owned JDBC operations for the tenant's exam distribution records. */
final class DistributionRepository {
    private static final String SESSION_COLUMNS = """
            s.id AS session_id, s.teacher, s.title, s.subject, s.exam_at, s.opens_at, s.closes_at,
            s.published_at, s.revoked_at
            """;
    private static final String VERSION_COLUMNS = """
            v.id AS version_id, v.session_id AS version_session_id, v.number AS version_number,
            v.sha256 AS version_sha256, v.text_sha256, v.key_version AS version_key_version
            """;
    private static final String COPY_COLUMNS = """
            c.id AS copy_id, c.session_id AS copy_session_id, c.version_id AS copy_version_id,
            c.recipient, c.sha256 AS copy_sha256, c.signature, c.key_version AS copy_key_version, c.download_count
            """;
    private static final String COPY_JOIN_VERSION = """
            FROM examguard.exam_copies c
            JOIN examguard.exam_versions v
              ON (v.tenant, v.session_id, v.id) = (c.tenant, c.session_id, c.version_id)
            """;

    private DistributionRepository() {
    }

    record Session(UUID id, String teacher, String title, String subject, Instant examAt,
                   Instant opensAt, Instant closesAt, Instant publishedAt, Instant revokedAt) {
    }

    record Version(UUID id, UUID sessionId, int number, String sha256, String textSha256, int keyVersion) {
    }

    record Copy(UUID id, UUID sessionId, UUID versionId, String recipient, String sha256,
                byte[] signature, int keyVersion, int downloadCount) {
    }

    record Evidence(Version version, Copy copy) {
    }

    record DownloadCandidate(Session session, Evidence evidence) {
    }

    record AssignedCopy(UUID copyId, Session session, int downloadCount) {
    }

    static void insertSession(Connection connection, TenantId tenant, Session session) throws SQLException {
        updateOne(connection, tenant, """
                INSERT INTO examguard.exam_sessions
                    (tenant, id, teacher, title, subject, exam_at, opens_at, closes_at, published_at, revoked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, session.id(), session.teacher(), session.title(), session.subject(), session.examAt(),
                session.opensAt(), session.closesAt(), session.publishedAt(), session.revokedAt());
    }

    static Optional<Session> findSession(Connection connection, TenantId tenant, UUID sessionId, String teacher,
                                         boolean lock) throws SQLException {
        String sql = """
                SELECT %s
                FROM examguard.exam_sessions s WHERE s.tenant = ? AND s.id = ? AND s.teacher = ?
                """.formatted(SESSION_COLUMNS);
        if (lock) {
            requireTransaction(connection);
            sql += "FOR UPDATE OF s";
        }
        return first(connection, tenant, sql, DistributionRepository::readSession, sessionId, teacher);
    }

    static Optional<Version> latestVersion(Connection connection, TenantId tenant, UUID sessionId)
            throws SQLException {
        return first(connection, tenant, """
                SELECT %s
                FROM examguard.exam_versions v WHERE v.tenant = ? AND v.session_id = ?
                ORDER BY v.number DESC LIMIT 1
                """.formatted(VERSION_COLUMNS), DistributionRepository::readVersion, sessionId);
    }

    static void insertVersion(Connection connection, TenantId tenant, Version version) throws SQLException {
        updateOne(connection, tenant, """
                INSERT INTO examguard.exam_versions (tenant, id, session_id, number, sha256, text_sha256, key_version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """, version.id(), version.sessionId(), version.number(), version.sha256(),
                version.textSha256(), version.keyVersion());
    }

    static boolean recipientsAreEligible(Connection connection, TenantId tenant, List<String> recipients)
            throws SQLException {
        String parameters = String.join(", ", Collections.nCopies(recipients.size(), "?"));
        List<String> matches = list(connection, tenant, """
                SELECT username FROM examguard.exam_officer_directory
                WHERE tenant = ? AND username IN (%s)
                """.formatted(parameters), row -> row.getString("username"), recipients.toArray());
        return Set.copyOf(matches).containsAll(recipients);
    }

    static void insertCopy(Connection connection, TenantId tenant, Copy copy) throws SQLException {
        updateOne(connection, tenant, """
                INSERT INTO examguard.exam_copies
                    (tenant, id, session_id, version_id, recipient, sha256, signature, key_version, download_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, copy.id(), copy.sessionId(), copy.versionId(), copy.recipient(), copy.sha256(),
                copy.signature(), copy.keyVersion(), copy.downloadCount());
    }

    static void markPublished(Connection connection, TenantId tenant, UUID sessionId, Instant at)
            throws SQLException {
        updateOne(connection, tenant, """
                WITH scope AS (SELECT CAST(? AS varchar(32)) AS tenant)
                UPDATE examguard.exam_sessions s SET published_at = ?
                FROM scope WHERE s.tenant = scope.tenant AND s.id = ?
                  AND s.published_at IS NULL AND s.revoked_at IS NULL
                """, at, sessionId);
    }

    static void markRevoked(Connection connection, TenantId tenant, UUID sessionId, Instant at) throws SQLException {
        updateOne(connection, tenant, """
                WITH scope AS (SELECT CAST(? AS varchar(32)) AS tenant)
                UPDATE examguard.exam_sessions s SET revoked_at = ?
                FROM scope WHERE s.tenant = scope.tenant AND s.id = ? AND s.revoked_at IS NULL
                """, at, sessionId);
    }

    static List<AssignedCopy> listAssignedCopies(Connection connection, TenantId tenant, String recipient,
                                                  int limit, UUID after) throws SQLException {
        String sql = """
                SELECT %s, c.id AS copy_id, c.download_count
                FROM examguard.exam_copies c
                JOIN examguard.exam_sessions s ON (s.tenant, s.id) = (c.tenant, c.session_id)
                WHERE c.tenant = ? AND c.recipient = ? AND s.published_at IS NOT NULL
                """.formatted(SESSION_COLUMNS);
        Object[] parameters = {recipient, limit};
        if (after != null) {
            sql += """
                    AND (s.exam_at, c.id) < (
                        SELECT a.exam_at, p.id
                        FROM examguard.exam_copies p
                        JOIN examguard.exam_sessions a ON (a.tenant, a.id) = (p.tenant, p.session_id)
                        WHERE p.tenant = ? AND p.recipient = ? AND p.id = ? AND a.published_at IS NOT NULL
                    )
                    """;
            parameters = new Object[]{recipient, tenant.value(), recipient, after, limit};
        }
        return list(connection, tenant, sql + "ORDER BY s.exam_at DESC, c.id DESC LIMIT ?",
                row -> new AssignedCopy(row.getObject("copy_id", UUID.class), readSession(row),
                        row.getInt("download_count")), parameters);
    }

    static Optional<DownloadCandidate> lockDownload(Connection connection, TenantId tenant, UUID copyId,
                                                     String recipient) throws SQLException {
        requireTransaction(connection);
        // The exclusive copy lock serializes repeated downloads. Shared session locks allow
        // different recipients to proceed concurrently and make revocation wait for a download.
        return first(connection, tenant, """
                SELECT %s, %s, %s
                %s
                JOIN examguard.exam_sessions s ON (s.tenant, s.id) = (c.tenant, c.session_id)
                WHERE c.tenant = ? AND c.id = ? AND c.recipient = ?
                FOR UPDATE OF c FOR SHARE OF s
                """.formatted(SESSION_COLUMNS, VERSION_COLUMNS, COPY_COLUMNS, COPY_JOIN_VERSION),
                row -> new DownloadCandidate(readSession(row), readEvidence(row)), copyId, recipient);
    }

    static void recordDownload(Connection connection, TenantId tenant, UUID copyId, UUID receiptId,
                               String recipient, Instant at, int keyVersion, byte[] signature) throws SQLException {
        updateOne(connection, tenant, """
                WITH counted AS (
                    UPDATE examguard.exam_copies SET download_count = download_count + 1
                    WHERE tenant = ? AND id = ? AND recipient = ? AND download_count < 3
                    RETURNING tenant, id, recipient
                )
                INSERT INTO examguard.download_receipts
                    (tenant, id, copy_id, recipient, downloaded_at, key_version, signature)
                SELECT tenant, ?, id, recipient, ?, ?, ? FROM counted
                """, copyId, recipient, receiptId, at, keyVersion, signature);
    }

    static Optional<Evidence> findCopy(Connection connection, TenantId tenant, UUID copyId) throws SQLException {
        return first(connection, tenant, """
                SELECT %s, %s
                %s
                WHERE c.tenant = ? AND c.id = ?
                """.formatted(VERSION_COLUMNS, COPY_COLUMNS, COPY_JOIN_VERSION),
                DistributionRepository::readEvidence, copyId);
    }

    static List<Evidence> publishedEvidence(Connection connection, TenantId tenant, UUID exam, int limit)
            throws SQLException {
        return list(connection, tenant, """
                SELECT %s, %s
                %s
                JOIN examguard.exam_sessions s ON (c.tenant, c.session_id) = (s.tenant, s.id)
                WHERE c.tenant = ? AND c.session_id = ? AND s.published_at IS NOT NULL
                ORDER BY c.id LIMIT ?
                """.formatted(VERSION_COLUMNS, COPY_COLUMNS, COPY_JOIN_VERSION),
                DistributionRepository::readEvidence, exam, limit);
    }

    static List<Evidence> findBySha256(Connection connection, TenantId tenant, String sha256) throws SQLException {
        return list(connection, tenant, """
                SELECT %s, %s
                %s
                WHERE c.tenant = ? AND c.sha256 = ? ORDER BY c.id LIMIT 2
                """.formatted(VERSION_COLUMNS, COPY_COLUMNS, COPY_JOIN_VERSION),
                DistributionRepository::readEvidence, sha256);
    }

    record PublishedExam(UUID sessionId, int keyVersion) { }

    static List<PublishedExam> publishedExams(Connection connection, TenantId tenant, int limit) throws SQLException {
        return list(connection, tenant, """
                SELECT DISTINCT c.session_id, c.key_version
                FROM examguard.exam_copies c
                JOIN examguard.exam_sessions s ON (s.tenant, s.id) = (c.tenant, c.session_id)
                WHERE c.tenant = ? AND s.published_at IS NOT NULL
                ORDER BY c.key_version, c.session_id LIMIT ?
                """, row -> new PublishedExam(row.getObject(1, UUID.class), row.getInt(2)), limit);
    }

    static List<Version> findPublishedVersionsByText(Connection connection, TenantId tenant, String textSha256,
                                                     int limit) throws SQLException {
        return list(connection, tenant, """
                SELECT %s
                FROM examguard.exam_versions v
                JOIN examguard.exam_sessions s ON (s.tenant, s.id) = (v.tenant, v.session_id)
                WHERE v.tenant = ? AND v.text_sha256 = ? AND s.published_at IS NOT NULL
                  AND EXISTS (
                      SELECT 1 FROM examguard.exam_copies c WHERE (c.tenant, c.version_id) = (v.tenant, v.id)
                  )
                ORDER BY v.id LIMIT ?
                """.formatted(VERSION_COLUMNS), DistributionRepository::readVersion, textSha256, limit);
    }

    static List<Copy> findCopiesForVersion(Connection connection, TenantId tenant, UUID versionId)
            throws SQLException {
        return list(connection, tenant, """
                SELECT %s
                FROM examguard.exam_copies c WHERE c.tenant = ? AND c.version_id = ? ORDER BY c.id
                """.formatted(COPY_COLUMNS), DistributionRepository::readCopy, versionId);
    }

    static void appendAudit(Connection connection, TenantId tenant, String action, String actor, UUID resource,
                            Instant at, String outcome) throws SQLException {
        requireTransaction(connection);
        try (PreparedStatement statement = connection.prepareStatement("""
                SELECT pg_advisory_xact_lock(hashtextextended('examguard.distribution.audit:' || ?, 0))
                """)) {
            statement.setString(1, tenant.value());
            statement.execute();
        }
        // Keep the insertion in a separate statement so READ COMMITTED sees the tail committed
        // by a preceding transaction while this one waited for the lock.
        updateOne(connection, tenant, """
                WITH scope AS (SELECT CAST(? AS varchar(32)) AS tenant)
                INSERT INTO examguard.audit_events
                    (tenant, event_no, action, actor, resource_id, occurred_at, outcome, previous_hash)
                SELECT scope.tenant, COALESCE(previous.event_no, 0) + 1, ?, ?, ?, ?, ?, previous.event_hash
                FROM scope LEFT JOIN LATERAL (
                    SELECT event_no, event_hash FROM examguard.audit_events
                    WHERE tenant = scope.tenant ORDER BY event_no DESC LIMIT 1
                ) previous ON true
                """, action, actor, resource, at, outcome);
    }

    private static Session readSession(ResultSet row) throws SQLException {
        return new Session(row.getObject("session_id", UUID.class), row.getString("teacher"),
                row.getString("title"), row.getString("subject"), readInstant(row, "exam_at"),
                readInstant(row, "opens_at"), readInstant(row, "closes_at"),
                readInstant(row, "published_at"), readInstant(row, "revoked_at"));
    }

    private static Version readVersion(ResultSet row) throws SQLException {
        return new Version(row.getObject("version_id", UUID.class), row.getObject("version_session_id", UUID.class),
                row.getInt("version_number"), row.getString("version_sha256"), row.getString("text_sha256"),
                row.getInt("version_key_version"));
    }

    private static Copy readCopy(ResultSet row) throws SQLException {
        return new Copy(row.getObject("copy_id", UUID.class), row.getObject("copy_session_id", UUID.class),
                row.getObject("copy_version_id", UUID.class), row.getString("recipient"), row.getString("copy_sha256"),
                row.getBytes("signature"), row.getInt("copy_key_version"), row.getInt("download_count"));
    }

    private static Evidence readEvidence(ResultSet row) throws SQLException {
        return new Evidence(readVersion(row), readCopy(row));
    }

    private static Instant readInstant(ResultSet row, String column) throws SQLException {
        OffsetDateTime time = row.getObject(column, OffsetDateTime.class);
        return time == null ? null : time.toInstant();
    }

    private static void requireTransaction(Connection connection) throws SQLException {
        if (connection.getAutoCommit()) {
            throw new SQLException("ExamGuard distribution locks require an explicit transaction", "25000");
        }
    }

    private static void bind(PreparedStatement statement, TenantId tenant, Object... parameters) throws SQLException {
        statement.setString(1, tenant.value());
        for (int i = 0; i < parameters.length; i++) {
            Object value = parameters[i];
            statement.setObject(i + 2, value instanceof Instant time ? time.atOffset(ZoneOffset.UTC) : value);
        }
    }

    private static void updateOne(Connection connection, TenantId tenant, String sql, Object... parameters)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            bind(statement, tenant, parameters);
            if (statement.executeUpdate() != 1) {
                throw new SQLException("ExamGuard distribution write expected one affected record", "02000");
            }
        }
    }

    private static <T> Optional<T> first(Connection connection, TenantId tenant, String sql, RowMapper<T> mapper,
                                         Object... parameters) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            bind(statement, tenant, parameters);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? Optional.of(mapper.read(result)) : Optional.empty();
            }
        }
    }

    private static <T> List<T> list(Connection connection, TenantId tenant, String sql, RowMapper<T> mapper,
                                   Object... parameters) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            bind(statement, tenant, parameters);
            try (ResultSet result = statement.executeQuery()) {
                List<T> values = new ArrayList<>();
                while (result.next()) {
                    values.add(mapper.read(result));
                }
                return values;
            }
        }
    }

    @FunctionalInterface
    private interface RowMapper<T> {
        T read(ResultSet row) throws SQLException;
    }
}
