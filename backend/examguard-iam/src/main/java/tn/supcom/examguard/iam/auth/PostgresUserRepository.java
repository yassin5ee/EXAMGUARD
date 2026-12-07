package tn.supcom.examguard.iam.auth;

import tn.supcom.examguard.domain.TenantId;

import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;

/** Annuaire JDBC en lecture seule, rattache au pool WildFly par JNDI. */
final class PostgresUserRepository implements UserRepository {
    private final Connections connections;

    PostgresUserRepository(String jndiName) {
        this(() -> {
            if (!jndiName.startsWith("java:") || jndiName.length() == "java:".length()) {
                throw new NamingException("Un nom JNDI local est requis");
            }
            if (!(InitialContext.doLookup(jndiName) instanceof DataSource dataSource)) {
                throw new NamingException("La ressource JNDI doit etre un DataSource");
            }
            return dataSource.getConnection();
        });
    }

    PostgresUserRepository(Connections connections) {
        this.connections = connections;
    }

    @Override
    public Optional<UserAccount> findByUsername(TenantId tenant, String username) {
        if (tenant == null || username == null) {
            return Optional.empty();
        }
        String canonical = UserRepository.canonicalUsername(username);
        try (var connection = connections.open(); var statement = connection.prepareStatement("""
                SELECT password_hash, role, enabled FROM examguard.iam_accounts
                WHERE tenant = ? AND username = ?
                """)) {
            statement.setString(1, tenant.value());
            statement.setString(2, canonical);
            try (var rows = statement.executeQuery()) {
                if (rows.next()) {
                    return Optional.of(new UserAccount(tenant, canonical, rows.getString("password_hash"),
                            rows.getString("role"), rows.getBoolean("enabled")));
                }
                return Optional.empty();
            }
        } catch (SQLException | NamingException | IllegalArgumentException failure) {
            throw new Unavailable(failure);
        }
    }

    @Override
    public int size() {
        try (var connection = connections.open(); var statement = connection.prepareStatement("""
                SELECT count(*) FROM examguard.iam_accounts
                """); var rows = statement.executeQuery()) {
            rows.next();
            return rows.getInt(1);
        } catch (SQLException | NamingException failure) {
            throw new Unavailable(failure);
        }
    }

    @FunctionalInterface
    interface Connections {
        Connection open() throws SQLException, NamingException;
    }
}
