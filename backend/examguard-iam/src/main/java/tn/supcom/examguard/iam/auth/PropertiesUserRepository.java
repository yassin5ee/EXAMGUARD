package tn.supcom.examguard.iam.auth;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.examguard.domain.Roles;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Annuaire lu dans un fichier de proprietes exterieur au depot.
 *
 * <p>Format d'une ligne, un compte par ligne :
 * <pre>
 *   &lt;identifiant&gt; = &lt;ROLE&gt; : &lt;empreinte Argon2id PHC&gt;
 *   alice = ENSEIGNANT : $argon2id$v=19$m=65536,t=3,p=4$...$...
 * </pre>
 *
 * <p>Le chemin du fichier est donne par la propriete systeme
 * {@code examguard.iam.users}. <b>Aucune valeur par defaut, et aucun compte en dur.</b>
 * Sans configuration l'annuaire est vide et toute connexion echoue : c'est un refus par
 * defaut. Un jeu de comptes de demonstration livre dans le depot serait devenu, le jour
 * du deploiement, un jeu de comptes de production -- c'est une des facons les plus
 * banales de livrer une porte ouverte.
 *
 * <p>L'outil {@code tn.supcom.examguard.iam.tool.HashPassword} produit les lignes de ce
 * fichier.
 *
 * <p>Le fichier est lu une fois, au demarrage. Un changement de compte demande donc un
 * redeploiement -- limite assumee de cette etape, que la bascule vers PostgreSQL leve.
 */
@ApplicationScoped
public class PropertiesUserRepository implements UserRepository {

    /** Propriete systeme donnant le chemin du fichier de comptes. */
    public static final String USERS_PROPERTY = "examguard.iam.users";

    private static final Logger LOGGER = Logger.getLogger(PropertiesUserRepository.class.getName());

    private final Map<String, UserAccount> accounts = new ConcurrentHashMap<>();

    @PostConstruct
    void load() {
        String location = System.getProperty(USERS_PROPERTY);
        if (location == null || location.isBlank()) {
            LOGGER.log(Level.WARNING, () -> "Annuaire vide : la propriete " + USERS_PROPERTY
                    + " n'est pas definie, aucune connexion ne peut aboutir.");
            return;
        }
        Path path = Path.of(location);
        Properties raw = new Properties();
        try (Reader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            raw.load(reader);
        } catch (IOException e) {
            // Le chemin est journalise, jamais le contenu.
            LOGGER.log(Level.SEVERE, e, () -> "Annuaire illisible : " + path);
            return;
        }

        for (String username : raw.stringPropertyNames()) {
            parse(username, raw.getProperty(username))
                    .ifPresent(account -> accounts.put(account.username(), account));
        }
        LOGGER.log(Level.INFO, () -> "Annuaire charge : " + accounts.size()
                + " compte(s) depuis " + path);
    }

    @Override
    public Optional<UserAccount> findByUsername(String username) {
        return username == null ? Optional.empty()
                : Optional.ofNullable(accounts.get(username.toLowerCase(Locale.ROOT)));
    }

    @Override
    public int size() {
        return accounts.size();
    }

    /**
     * Analyse une ligne. Une ligne fautive est ignoree avec un avertissement plutot que
     * de faire echouer le demarrage : un seul compte mal saisi ne doit pas priver les
     * autres de service. L'identifiant du compte fautif est journalise, jamais son
     * empreinte.
     */
    private static Optional<UserAccount> parse(String username, String value) {
        String account = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        int separator = value == null ? -1 : value.indexOf(':');
        if (account.isEmpty() || separator < 0) {
            LOGGER.log(Level.WARNING, () -> "Entree d'annuaire ignoree (format) : " + username);
            return Optional.empty();
        }
        String role = value.substring(0, separator).trim().toUpperCase(Locale.ROOT);
        String hash = value.substring(separator + 1).trim();
        if (!Roles.isKnown(role) || hash.isEmpty()) {
            LOGGER.log(Level.WARNING, () -> "Entree d'annuaire ignoree (role ou empreinte) : " + username);
            return Optional.empty();
        }
        return Optional.of(new UserAccount(account, hash, role, true));
    }
}
