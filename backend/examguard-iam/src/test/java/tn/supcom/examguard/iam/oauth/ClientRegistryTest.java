package tn.supcom.examguard.iam.oauth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.examguard.domain.TenantId;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Enregistrement des clients, et comparaison exacte des URI de redirection. */
class ClientRegistryTest {

    private static final TenantId SUPCOM = TenantId.of("supcom");

    private static PropertiesClientRegistry registryFrom(Path file) {
        System.setProperty(PropertiesClientRegistry.CLIENTS_PROPERTY, file.toString());
        try {
            PropertiesClientRegistry registry = new PropertiesClientRegistry();
            registry.load();
            return registry;
        } finally {
            System.clearProperty(PropertiesClientRegistry.CLIENTS_PROPERTY);
        }
    }

    @Test
    @DisplayName("sans configuration, le registre est vide et rien ne peut etre autorise")
    void failsClosedWithoutConfiguration() {
        System.clearProperty(PropertiesClientRegistry.CLIENTS_PROPERTY);
        PropertiesClientRegistry registry = new PropertiesClientRegistry();
        registry.load();

        // Aucun client de demonstration livre dans le depot : un tel client deviendrait
        // un client de production avec une redirect_uri que personne n'a relue.
        assertEquals(0, registry.size());
        assertTrue(registry.findByClientId("frontoffice").isEmpty());
    }

    @Test
    @DisplayName("un client a plusieurs URI de redirection est lu correctement")
    void readsMultipleRedirectUris(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("clients.properties");
        Files.writeString(file, """
                frontoffice = supcom https://examguard.tr3m0x.me/callback https://127.0.0.1:8443/callback
                admin = supcom https://admin.examguard.tr3m0x.me/callback
                """, StandardCharsets.UTF_8);

        PropertiesClientRegistry registry = registryFrom(file);

        assertEquals(2, registry.size());
        OAuthClient frontoffice = registry.findByClientId("frontoffice").orElseThrow();
        assertEquals(2, frontoffice.redirectUris().size());
        assertTrue(frontoffice.allows("https://examguard.tr3m0x.me/callback"));
        assertTrue(registry.findByClientId("admin").orElseThrow()
                .allows("https://admin.examguard.tr3m0x.me/callback"));
    }

    @Test
    @DisplayName("la comparaison des URI est exacte : aucune correspondance par prefixe")
    void redirectUriMatchingIsExact() {
        OAuthClient client = new OAuthClient(SUPCOM, "frontoffice",
                Set.of("https://examguard.tr3m0x.me/callback"));

        assertTrue(client.allows("https://examguard.tr3m0x.me/callback"));

        // Toutes ces variantes passeraient une correspondance par prefixe, que OAuth 2.0
        // tolerait et que OAuth 2.1 retire. Chacune envoie le code ailleurs.
        assertFalse(client.allows("https://examguard.tr3m0x.me/callback.attaquant.test"),
                "suffixe de domaine colle");
        assertFalse(client.allows("https://examguard.tr3m0x.me/callback/../../ailleurs"),
                "remontee de chemin");
        assertFalse(client.allows("https://examguard.tr3m0x.me/callback?next=//attaquant.test"),
                "parametre de redirection ajoute");
        assertFalse(client.allows("https://examguard.tr3m0x.me/callback/"),
                "barre finale : une URI s'enregistre telle qu'elle sera employee");
        assertFalse(client.allows("https://examguard.tr3m0x.me/Callback"), "casse du chemin");
        assertFalse(client.allows("http://examguard.tr3m0x.me/callback"), "schema abaisse");
        assertFalse(client.allows("https://attaquant.test/callback"), "autre hote");
        assertFalse(client.allows(null));
    }

    @Test
    @DisplayName("une URI de redirection en http ou porteuse d'un fragment est ecartee")
    void rejectsInsecureOrFragmentedUris(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("clients.properties");
        Files.writeString(file, """
                enclair = supcom http://examguard.tr3m0x.me/callback
                fragment = supcom https://examguard.tr3m0x.me/callback#jeton
                boucle = supcom http://127.0.0.1:8443/callback
                fauxlocal = supcom http://localhost.example/callback
                avecutilisateur = supcom https://user@examguard.local/callback
                sanslocataire = https://examguard.tr3m0x.me/callback
                mauvaislocataire = LOCATAIRE_INVALIDE https://examguard.tr3m0x.me/callback
                """, StandardCharsets.UTF_8);

        PropertiesClientRegistry registry = registryFrom(file);

        // http hors boucle locale : un code qui transite en clair est un code vole.
        assertTrue(registry.findByClientId("enclair").isEmpty());
        // Un fragment est interdit par la RFC, et casserait la comparaison exacte.
        assertTrue(registry.findByClientId("fragment").isEmpty());
        // La boucle locale reste toleree pour le developpement de clients natifs.
        assertTrue(registry.findByClientId("boucle").isPresent());
        assertTrue(registry.findByClientId("fauxlocal").isEmpty());
        assertTrue(registry.findByClientId("avecutilisateur").isEmpty());
        // Sans locataire, ou avec un locataire mal forme : refuse, jamais rattache a un
        // etablissement par defaut.
        assertTrue(registry.findByClientId("sanslocataire").isEmpty());
        assertTrue(registry.findByClientId("mauvaislocataire").isEmpty());
    }

    @Test
    @DisplayName("une ligne mal formee est ignoree sans faire tomber le registre")
    void skipsMalformedEntries(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("clients.properties");
        Files.writeString(file, """
                valide = supcom https://examguard.tr3m0x.me/callback
                sansuri =
                sansuripourlelocataire = supcom
                """, StandardCharsets.UTF_8);

        PropertiesClientRegistry registry = registryFrom(file);

        assertEquals(1, registry.size());
        assertTrue(registry.findByClientId("valide").isPresent());
        assertTrue(registry.findByClientId("sansuri").isEmpty());
        assertTrue(registry.findByClientId("sansuripourlelocataire").isEmpty());
    }

    @Test
    @DisplayName("un fichier illisible laisse le registre vide, sans exception")
    void unreadableFileLeavesRegistryEmpty(@TempDir Path dir) {
        PropertiesClientRegistry registry = registryFrom(dir.resolve("absent.properties"));

        assertEquals(0, registry.size());
    }

    @Test
    @DisplayName("un client sans identifiant ou sans URI ne peut pas etre construit")
    void refusesToBuildAnInvalidClient() {
        assertThrows(IllegalArgumentException.class,
                () -> new OAuthClient(SUPCOM, "", Set.of("https://examguard.tr3m0x.me/callback")));
        assertThrows(IllegalArgumentException.class,
                () -> new OAuthClient(SUPCOM, "frontoffice", Set.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new OAuthClient(SUPCOM, "frontoffice", null));
    }
}
