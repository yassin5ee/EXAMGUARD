package tn.supcom.examguard.iam.auth;

import org.junit.jupiter.api.Test;
import tn.supcom.examguard.domain.TenantId;

import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

class UserRepositoryConfigurationTest {
    private static final TenantId SUPCOM = TenantId.of("supcom");

    @Test
    void absentDatasourceSelectsDemo() {
        var demo = new PropertiesUserRepository();
        assertSame(demo, UserRepositoryConfiguration.select(null, () -> demo));
    }

    @Test
    void blankConfiguredDatasourceFailsClosed() {
        var configured = UserRepositoryConfiguration.select(" ", () -> fail("Unexpected demo fallback"));
        assertThrows(UserRepository.Unavailable.class, () -> configured.findByUsername(SUPCOM, "Alice"));
    }

    @Test
    void databaseFailureHasAGenericError() {
        var repository = new PostgresUserRepository(() -> { throw new SQLException("Database offline"); });
        var failure = assertThrows(UserRepository.Unavailable.class,
                () -> repository.findByUsername(SUPCOM, "alice"));
        assertEquals("Annuaire de comptes indisponible", failure.getMessage());
    }
}
