package tn.supcom.examguard.iam.oauth;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.examguard.domain.TenantId;

import java.io.IOException;
import java.io.Reader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Registre de clients lu dans un fichier de proprietes exterieur au depot.
 *
 * <pre>
 *   &lt;client_id&gt; = &lt;locataire&gt; &lt;redirect_uri&gt; [ &lt;redirect_uri&gt; ... ]
 *   frontoffice-supcom = supcom https://examguard.tr3m0x.me/callback
 *   admin-supcom       = supcom https://admin.examguard.tr3m0x.me/callback
 *   frontoffice-enit   = enit   https://enit.examguard.tr3m0x.me/callback
 * </pre>
 *
 * <p>Le locataire est le <b>premier</b> champ, et il est obligatoire : c'est lui qui
 * determine l'etablissement de toute la transaction OAuth. Une entree sans locataire est
 * refusee plutot que rattachee a un etablissement par defaut.
 *
 * <p>Chemin donne par {@code examguard.iam.clients}. Comme pour l'annuaire des
 * comptes : <b>aucune valeur par defaut, aucun client en dur.</b> Sans configuration le
 * registre est vide et toute demande d'autorisation echoue. Un client de demonstration
 * livre dans le depot serait devenu un client de production, avec une URI de
 * redirection que personne n'a relue.
 */
@ApplicationScoped
public class PropertiesClientRegistry implements ClientRegistry {

    /** Propriete systeme donnant le chemin du fichier de clients. */
    public static final String CLIENTS_PROPERTY = "examguard.iam.clients";

    private static final Logger LOGGER = Logger.getLogger(PropertiesClientRegistry.class.getName());

    private final Map<String, OAuthClient> clients = new ConcurrentHashMap<>();

    @PostConstruct
    void load() {
        String location = System.getProperty(CLIENTS_PROPERTY);
        if (location == null || location.isBlank()) {
            LOGGER.log(Level.WARNING, () -> "Registre de clients vide : " + CLIENTS_PROPERTY
                    + " n'est pas definie, aucune autorisation ne peut aboutir.");
            return;
        }
        Path path = Path.of(location);
        Properties raw = new Properties();
        try (Reader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            raw.load(reader);
        } catch (IOException e) {
            LOGGER.log(Level.SEVERE, e, () -> "Registre de clients illisible : " + path);
            return;
        }
        for (String clientId : raw.stringPropertyNames()) {
            parse(clientId, raw.getProperty(clientId))
                    .ifPresent(client -> clients.put(client.clientId(), client));
        }
        LOGGER.log(Level.INFO, () -> "Registre charge : " + clients.size()
                + " client(s) depuis " + path);
    }

    @Override
    public Optional<OAuthClient> findByClientId(String clientId) {
        return clientId == null ? Optional.empty() : Optional.ofNullable(clients.get(clientId));
    }

    @Override
    public int size() {
        return clients.size();
    }

    private static Optional<OAuthClient> parse(String clientId, String value) {
        String id = clientId == null ? "" : clientId.trim();
        if (id.isEmpty() || value == null || value.isBlank()) {
            LOGGER.log(Level.WARNING, () -> "Client ignore (format) : " + clientId);
            return Optional.empty();
        }
        String[] fields = value.trim().split("\\s+");
        if (fields.length < 2) {
            LOGGER.log(Level.WARNING, () -> "Client ignore"
                    + " (attendu <locataire> <redirect_uri> ...) : " + clientId);
            return Optional.empty();
        }
        Optional<TenantId> tenant = TenantId.parse(fields[0]);
        if (tenant.isEmpty()) {
            LOGGER.log(Level.WARNING, () -> "Client ignore (locataire invalide) : " + clientId);
            return Optional.empty();
        }
        Set<String> uris = new LinkedHashSet<>(
                Arrays.asList(fields).subList(1, fields.length));
        uris.removeIf(uri -> !isAcceptableRedirectUri(uri));
        if (uris.isEmpty()) {
            LOGGER.log(Level.WARNING, () -> "Client ignore (aucune redirect_uri valide) : " + clientId);
            return Optional.empty();
        }
        return Optional.of(new OAuthClient(tenant.get(), id, uris));
    }

    /**
     * Controles minimaux a l'enregistrement.
     *
     * <p>HTTPS exige, sauf sur la boucle locale -- OAuth 2.1 tolere {@code http} sur
     * {@code 127.0.0.1} pour les clients natifs en developpement, mais nulle part
     * ailleurs : un code d'autorisation qui transite en clair est un code vole.
     *
     * <p>Aucun fragment : la RFC l'interdit, et un fragment present empecherait la
     * comparaison exacte de fonctionner comme prevu.
     */
    private static boolean isAcceptableRedirectUri(String uri) {
        try {
            URI redirect = URI.create(uri);
            String host = redirect.getHost();
            if (host == null || redirect.getRawUserInfo() != null || redirect.getRawFragment() != null
                    || redirect.getPort() > 65535) {
                return false;
            }
            return "https".equals(redirect.getScheme()) || ("http".equals(redirect.getScheme())
                    && ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host)));
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }
}
