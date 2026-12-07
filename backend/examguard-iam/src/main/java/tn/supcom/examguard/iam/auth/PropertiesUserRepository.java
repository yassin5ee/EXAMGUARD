package tn.supcom.examguard.iam.auth;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Typed;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;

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
@Typed(PropertiesUserRepository.class)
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
                    .ifPresent(account -> accounts.put(
                            key(account.tenant(), account.username()), account));
        }
        LOGGER.log(Level.INFO, () -> "Annuaire charge : " + accounts.size()
                + " compte(s) depuis " + path);
    }

    @Override
    public Optional<UserAccount> findByUsername(TenantId tenant, String username) {
        if (tenant == null || username == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(accounts.get(key(tenant, username)));
    }

    /**
     * Cle composite de l'annuaire.
     *
     * <p>Le locataire et l'identifiant sont joints par une barre oblique, caractere
     * qu'aucun des deux ne peut contenir -- {@link TenantId} l'interdit par sa forme, et
     * {@code USERNAME} cote endpoint ne l'admet pas davantage. La cle est donc sans
     * ambiguite : {@code a/b} ne peut venir que du couple ({@code a}, {@code b}).
     */
    private static String key(TenantId tenant, String username) {
        return tenant.value() + '/' + UserRepository.canonicalUsername(username);
    }

    @Override
    public int size() {
        return accounts.size();
    }

    /**
     * Analyse une entree d'annuaire.
     *
     * <p>Une ligne fautive est ignoree avec un avertissement plutot que de faire
     * echouer le demarrage : un seul compte mal saisi ne doit pas priver les autres de
     * service. L'identifiant du compte fautif est journalise, jamais son empreinte.
     *
     * <pre>
     *   &lt;locataire&gt;/&lt;identifiant&gt; = &lt;ROLE&gt;:&lt;empreinte Argon2id PHC&gt;
     *   supcom/alice = ENSEIGNANT:$argon2id$v=19$m=65536,t=3,p=4$...
     *   enit/alice   = AUDITEUR:$argon2id$v=19$m=65536,t=3,p=4$...
     * </pre>
     *
     * <p>Les deux lignes ci-dessus sont <b>deux comptes distincts</b> : le meme
     * identifiant dans deux etablissements ne designe pas la meme personne.
     *
     * <p>Une entree sans locataire est refusee, et non rattachee a un etablissement par
     * defaut. Un defaut ici signifierait qu'une faute de frappe dans un fichier de
     * configuration place silencieusement un compte chez le mauvais etablissement.
     */
    private static Optional<UserAccount> parse(String entry, String value) {
        String raw = entry == null ? "" : entry.trim();
        int slash = raw.indexOf('/');
        if (slash <= 0 || slash == raw.length() - 1) {
            LOGGER.log(Level.WARNING, () -> "Entree d'annuaire ignoree"
                    + " (attendu <locataire>/<identifiant>) : " + entry);
            return Optional.empty();
        }
        Optional<TenantId> tenant = TenantId.parse(raw.substring(0, slash));
        if (tenant.isEmpty()) {
            LOGGER.log(Level.WARNING, () -> "Entree d'annuaire ignoree (locataire) : " + entry);
            return Optional.empty();
        }
        String account = raw.substring(slash + 1).toLowerCase(Locale.ROOT);
        int separator = value == null ? -1 : value.indexOf(':');
        if (account.isEmpty() || separator < 0) {
            LOGGER.log(Level.WARNING, () -> "Entree d'annuaire ignoree (format) : " + entry);
            return Optional.empty();
        }
        String role = value.substring(0, separator).trim().toUpperCase(Locale.ROOT);
        String hash = value.substring(separator + 1).trim();
        if (!Roles.isKnown(role) || hash.isEmpty()) {
            LOGGER.log(Level.WARNING, () -> "Entree d'annuaire ignoree (role ou empreinte) : " + entry);
            return Optional.empty();
        }
        return Optional.of(new UserAccount(tenant.get(), account, hash, role, true));
    }
}
