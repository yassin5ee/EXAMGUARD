package tn.supcom.examguard.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** La forme d'un identifiant d'etablissement, et ce que sa severite protege. */
class TenantIdTest {

    @Test
    @DisplayName("une forme valide est acceptee et normalisee")
    void acceptsAndNormalises() {
        assertEquals("supcom", TenantId.of("supcom").value());
        assertEquals("supcom", TenantId.of("  SUPCOM  ").value(), "casse et espaces");
        assertEquals("enit-2026", TenantId.of("ENIT-2026").value());
        assertEquals("a1", TenantId.of("a1").value(), "deux caracteres : minimum");
        assertEquals("supcom", TenantId.of("supcom").toString());
    }

    @Test
    @DisplayName("tout ce qui pourrait brouiller un chemin d'URL est refuse")
    void refusesAnythingThatCouldConfuseAPath() {
        // Cette valeur est ecrite dans un chemin : chacune de ces formes est une
        // tentative de traversee ou d'ambiguite d'encodage.
        for (String hostile : new String[]{
                "..", "../enit", "sup/com", "sup\\com", "sup%2fcom", "sup com",
                "sup.com", "sup:com", "sup?com", "sup#com", "sup&com", "sup=com",
                ".", "./x", "%00", "sup\u0000com", "sup\ncom"}) {
            assertFalse(TenantId.isWellFormed(hostile), "accepte a tort : " + hostile);
            assertTrue(TenantId.parse(hostile).isEmpty(), "analyse a tort : " + hostile);
        }
    }

    @Test
    @DisplayName("le deux-points est refuse, car il separe l'objectif du locataire dans le pied")
    void refusesTheFooterSeparator() {
        // Si un identifiant pouvait contenir deux-points, le pied eg.access.v1:a:b
        // serait ambigu, et deux etablissements differents pourraient produire le meme
        // pied. C'est la raison precise de cette exclusion.
        assertFalse(TenantId.isWellFormed("a:b"));
        assertEquals(':', TenantId.FOOTER_SEPARATOR);

        byte[] footer = TokenPurpose.ACCESS.footer(TenantId.of("supcom"));
        assertEquals("eg.access.v1:supcom", new String(footer, StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("les bornes de longueur et le premier caractere sont imposes")
    void enforcesLengthAndFirstCharacter() {
        assertTrue(TenantId.parse("ab").isPresent(), "2 : minimum");
        assertTrue(TenantId.parse("a".repeat(32)).isPresent(), "32 : maximum");
        assertFalse(TenantId.isWellFormed("a"), "1 : trop court");
        assertFalse(TenantId.isWellFormed("a".repeat(33)), "33 : trop long");
        assertFalse(TenantId.isWellFormed(""), "vide");

        // Un identifiant ne commence pas par un trait d'union : une valeur comme -v
        // finirait un jour interpretee comme une option par un script.
        assertFalse(TenantId.isWellFormed("-supcom"));
        assertTrue(TenantId.isWellFormed("supcom-"), "en fin, c'est admis");
    }

    @Test
    @DisplayName("of leve une exception, parse n'en leve pas")
    void ofThrowsWhereParseStaysQuiet() {
        // of() pour la configuration : une faute doit etre bruyante au demarrage.
        assertThrows(IllegalArgumentException.class, () -> TenantId.of("../enit"));
        assertThrows(IllegalArgumentException.class, () -> TenantId.of(null));

        // parse() pour une requete : un segment inconnu est un 404 ordinaire, pas un 500.
        assertTrue(TenantId.parse("../enit").isEmpty());
        assertTrue(TenantId.parse(null).isEmpty());
    }

    @Test
    @DisplayName("deux etablissements differents ne sont jamais egaux, ni ne produisent le meme pied")
    void distinctTenantsStayDistinct() {
        TenantId supcom = TenantId.of("supcom");
        TenantId enit = TenantId.of("enit");

        assertNotEquals(supcom, enit);
        assertEquals(supcom, TenantId.of("SUPCOM"), "la normalisation rend l'egalite fiable");

        for (TokenPurpose purpose : TokenPurpose.values()) {
            assertFalse(java.util.Arrays.equals(purpose.footer(supcom), purpose.footer(enit)),
                    "pieds identiques pour deux etablissements : " + purpose);
        }
    }

    @Test
    @DisplayName("un pied sans locataire ne peut pas etre construit")
    void footerAlwaysNeedsATenant() {
        // Il n'existe pas de variante sans locataire : c'est ce qui empeche qu'un appel
        // emette un jeton non cloisonne.
        for (TokenPurpose purpose : TokenPurpose.values()) {
            assertThrows(IllegalArgumentException.class, () -> purpose.footer(null));
        }
    }

    @Test
    @DisplayName("les trois objectifs restent distincts pour un meme etablissement")
    void purposesStayDistinctWithinATenant() {
        // Le cloisonnement par locataire ne doit pas avoir efface la separation par
        // objectif : les deux controles sont portes par le meme pied et doivent tenir
        // ensemble.
        TenantId supcom = TenantId.of("supcom");

        assertEquals("eg.code.v1:supcom",
                TokenPurpose.AUTHORIZATION_CODE.footerLabel(supcom));
        assertEquals("eg.access.v1:supcom", TokenPurpose.ACCESS.footerLabel(supcom));
        assertEquals("eg.refresh.v1:supcom", TokenPurpose.REFRESH.footerLabel(supcom));
    }
}
