package tn.supcom.examguard.iam.auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.postgresql.ds.PGSimpleDataSource;
import tn.supcom.examguard.crypto.Argon2idHasher;
import tn.supcom.examguard.crypto.ClientPasswordHash;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;

import java.sql.SQLException;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Exercises migration 002 on a disposable local PostgreSQL database. */
@EnabledIfSystemProperty(named = "examguard.iam.test.jdbcUrl", matches = ".+")
class PostgresUserRepositoryTest {
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1", "[::1]");
    private static final String USERNAME = "alice";

    @Test
    void looksUpCanonicalUserWithinATenantAndReturnsAccountState() throws SQLException {
        PGSimpleDataSource dataSource = new PGSimpleDataSource();
        dataSource.setURL(System.getProperty("examguard.iam.test.jdbcUrl"));
        assertTrue(LOOPBACK_HOSTS.containsAll(List.of(dataSource.getServerNames())),
                "La base PostgreSQL jetable doit etre locale.");
        dataSource.setUser(System.getenv().getOrDefault("EXAMGUARD_TEST_DB_USER", "postgres"));
        dataSource.setPassword(System.getenv("EXAMGUARD_TEST_DB_PASSWORD"));
        dataSource.setConnectTimeout(5);
        dataSource.setSocketTimeout(30);

        String suffix = UUID.randomUUID().toString().substring(0, 8);
        TenantId first = TenantId.of("iam-a-" + suffix);
        TenantId second = TenantId.of("iam-b-" + suffix);
        String passwordHash = Argon2idHasher.hash(ClientPasswordHash.decode(
                ClientPasswordHash.of(UUID.randomUUID().toString().toCharArray())));
        try {
            insert(dataSource, new UserAccount(first, USERNAME, passwordHash, Roles.ENSEIGNANT, true));
            insert(dataSource, new UserAccount(second, USERNAME, passwordHash, Roles.AUDITEUR, false));

            var repository = new PostgresUserRepository(dataSource::getConnection);
            var teacher = repository.findByUsername(first, " ALICE ").orElseThrow();
            assertEquals(first, teacher.tenant());
            assertEquals(USERNAME, teacher.username());
            assertEquals(passwordHash, teacher.passwordHash());
            assertEquals(Roles.ENSEIGNANT, teacher.role());
            assertTrue(teacher.enabled());

            var auditor = repository.findByUsername(second, USERNAME).orElseThrow();
            assertEquals(second, auditor.tenant());
            assertEquals(Roles.AUDITEUR, auditor.role());
            assertFalse(auditor.enabled());
            assertTrue(repository.findByUsername(TenantId.of("iam-c-" + suffix), USERNAME).isEmpty());
        } finally {
            try (var connection = dataSource.getConnection(); var statement = connection.prepareStatement("""
                    DELETE FROM examguard.iam_accounts WHERE tenant IN (?, ?) AND username = ?
                    """)) {
                statement.setString(1, first.value());
                statement.setString(2, second.value());
                statement.setString(3, USERNAME);
                statement.executeUpdate();
            }
        }
    }

    private static void insert(PGSimpleDataSource dataSource, UserAccount account) throws SQLException {
        try (var connection = dataSource.getConnection(); var statement = connection.prepareStatement("""
                INSERT INTO examguard.iam_accounts (tenant, username, password_hash, role, enabled)
                VALUES (?, ?, ?, ?, ?)
                """)) {
            statement.setString(1, account.tenant().value());
            statement.setString(2, account.username());
            statement.setString(3, account.passwordHash());
            statement.setString(4, account.role());
            statement.setBoolean(5, account.enabled());
            statement.executeUpdate();
        }
    }
}
