package tn.supcom.examguard.iam.auth;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.Produces;

import java.util.function.Supplier;

/** Fournit un seul annuaire aux ressources IAM. */
@ApplicationScoped
public class UserRepositoryConfiguration {
    public static final String DATASOURCE_PROPERTY = "examguard.iam.datasource";

    @Produces
    @ApplicationScoped
    UserRepository users(Instance<PropertiesUserRepository> demonstration) {
        return select(System.getProperty(DATASOURCE_PROPERTY), demonstration::get);
    }

    static UserRepository select(String jndiName, Supplier<UserRepository> demonstration) {
        return jndiName == null ? demonstration.get() : new PostgresUserRepository(jndiName.strip());
    }
}
