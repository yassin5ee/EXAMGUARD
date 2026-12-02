package tn.supcom.examguard.api.copies;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.supcom.examguard.domain.TenantId;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExamCopyStoreTest {

    private static final TenantId SUPCOM = TenantId.of("supcom");
    private static final TenantId ENIT = TenantId.of("enit");

    @Test
    void issuedPdfVerifiesAndOneChangedByteDoesNot() throws Exception {
        ExamCopyStore store = new ExamCopyStore();
        byte[] exam = samplePdf();
        UUID id = store.issue(SUPCOM, "amal", exam).orElseThrow();

        byte[] downloaded = store.download(SUPCOM, id, "amal").orElseThrow();
        assertEquals(ExamCopyStore.Verdict.VALID, store.verify(SUPCOM, id, downloaded).orElseThrow());
        assertEquals(ExamCopyStore.Verdict.HASH_MISMATCH, store.verify(SUPCOM, id, exam).orElseThrow());

        byte[] changed = downloaded.clone();
        changed[changed.length - 1] ^= 1;
        assertEquals(ExamCopyStore.Verdict.HASH_MISMATCH, store.verify(SUPCOM, id, changed).orElseThrow());
    }

    @Test
    void downloadRequiresTheAssignedRecipientAndAnExistingId() throws Exception {
        ExamCopyStore store = new ExamCopyStore();
        UUID id = store.issue(SUPCOM, "amal", samplePdf()).orElseThrow();

        assertTrue(store.download(SUPCOM, id, "sami").isEmpty());
        assertTrue(store.download(SUPCOM, UUID.randomUUID(), "amal").isEmpty());
    }

    @Test
    void identifiesTwoDistributionsWithoutProvidingACopyId() throws Exception {
        ExamCopyStore store = new ExamCopyStore();
        byte[] exam = samplePdf();
        UUID amal = store.issue(SUPCOM, "amal", exam).orElseThrow();
        UUID sami = store.issue(SUPCOM, "sami", exam).orElseThrow();
        byte[] amalPdf = store.download(SUPCOM, amal, "amal").orElseThrow();
        byte[] samiPdf = store.download(SUPCOM, sami, "sami").orElseThrow();

        assertFalse(Arrays.equals(amalPdf, samiPdf));
        assertEquals(new ExamCopyStore.Identification(amal, ExamCopyStore.Evidence.EXACT_MATCH),
                store.identify(SUPCOM, amalPdf).orElseThrow());
        assertEquals(new ExamCopyStore.Identification(sami, ExamCopyStore.Evidence.EXACT_MATCH),
                store.identify(SUPCOM, samiPdf).orElseThrow());
        assertEquals(new ExamCopyStore.Identification(amal, ExamCopyStore.Evidence.FINGERPRINT_HINT),
                store.identify(SUPCOM, resave(amalPdf)).orElseThrow());
        assertEquals(new ExamCopyStore.Identification(sami, ExamCopyStore.Evidence.FINGERPRINT_HINT),
                store.identify(SUPCOM, resave(samiPdf)).orElseThrow());
        assertTrue(store.identify(SUPCOM, exam).isEmpty());
        assertTrue(store.identify(SUPCOM, new byte[]{0}).isEmpty());
    }

    private static byte[] samplePdf() throws IOException {
        try (PDDocument document = new PDDocument(); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            PDType1Font font = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
            for (int pageIndex = 0; pageIndex < 4; pageIndex++) {
                PDPage page = new PDPage();
                document.addPage(page);
                try (PDPageContentStream content = new PDPageContentStream(document, page)) {
                    content.beginText();
                    content.setFont(font, 11);
                    content.setLeading(18);
                    content.newLineAtOffset(45, 700);
                    for (int line = 0; line < 8; line++) {
                        content.showText("Question" + (pageIndex * 8 + line + 1)
                                + " all answers should explain your reasoning in clear steps for this written exam.");
                        content.newLine();
                    }
                    content.endText();
                }
            }
            document.save(output);
            return output.toByteArray();
        }
    }

    private static byte[] resave(byte[] pdf) throws IOException {
        try (PDDocument document = Loader.loadPDF(pdf); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            document.getDocumentInformation().setTitle("Re-saved for an investigation");
            document.save(output);
            return output.toByteArray();
        }
    }

    @Test
    @DisplayName("un etablissement ne peut ni verifier ni identifier l'exemplaire d'un autre")
    void copiesAreIsolatedBetweenTenants() throws Exception {
        // Le trou que le cloisonnement ferme. Avant, verify ne recevait aucune identite
        // et identify parcourait tout le magasin : un auditeur pouvait soumettre un
        // document fuite et apprendre qu'il appartenait a l'exemplaire d'un autre
        // etablissement. Pour une plateforme de tracage de fuites, c'etait la fuite.
        ExamCopyStore store = new ExamCopyStore();
        byte[] exam = samplePdf();
        UUID supcomCopy = store.issue(SUPCOM, "amal", exam).orElseThrow();
        byte[] supcomPdf = store.download(SUPCOM, supcomCopy, "amal").orElseThrow();

        // Chez lui, tout fonctionne.
        assertEquals(ExamCopyStore.Verdict.VALID,
                store.verify(SUPCOM, supcomCopy, supcomPdf).orElseThrow());
        assertEquals(new ExamCopyStore.Identification(supcomCopy, ExamCopyStore.Evidence.EXACT_MATCH),
                store.identify(SUPCOM, supcomPdf).orElseThrow());

        // Depuis l'autre etablissement, l'exemplaire n'existe pas -- et la reponse ne
        // distingue pas "pas chez vous" de "inexistant".
        assertTrue(store.verify(ENIT, supcomCopy, supcomPdf).isEmpty(),
                "FUITE : enit verifie un exemplaire de supcom");
        assertTrue(store.download(ENIT, supcomCopy, "amal").isEmpty(),
                "FUITE : enit telecharge un exemplaire de supcom");
        assertTrue(store.identify(ENIT, supcomPdf).isEmpty(),
                "FUITE : enit identifie un document de supcom");

        // Y compris apres re-enregistrement du PDF, le chemin par empreinte
        // geometrique, qui est celui qui parcourait tout le magasin.
        assertTrue(store.identify(ENIT, resave(supcomPdf)).isEmpty(),
                "FUITE : la recherche par empreinte traverse les etablissements");
    }

    @Test
    @DisplayName("le meme sujet distribue par deux etablissements donne des exemplaires distincts")
    void theSameSourceExamIsNotSharedBetweenTenants() throws Exception {
        // Deux etablissements qui font passer le meme sujet ne doivent pas se retrouver
        // a partager un exemplaire source, ni les preuves associees.
        ExamCopyStore store = new ExamCopyStore();
        byte[] exam = samplePdf();
        UUID atSupcom = store.issue(SUPCOM, "amal", exam).orElseThrow();
        UUID atEnit = store.issue(ENIT, "amal", exam).orElseThrow();

        assertFalse(atSupcom.equals(atEnit));
        byte[] supcomPdf = store.download(SUPCOM, atSupcom, "amal").orElseThrow();
        byte[] enitPdf = store.download(ENIT, atEnit, "amal").orElseThrow();

        // Cles de marquage derivees par etablissement : les deux exemplaires portent des
        // codes differents, donc les documents different octet pour octet.
        assertFalse(Arrays.equals(supcomPdf, enitPdf),
                "deux etablissements ne doivent pas produire le meme exemplaire marque");

        // Et chacun n'identifie que le sien.
        assertEquals(atSupcom, store.identify(SUPCOM, supcomPdf).orElseThrow().copyId());
        assertEquals(atEnit, store.identify(ENIT, enitPdf).orElseThrow().copyId());
        assertTrue(store.identify(SUPCOM, enitPdf).isEmpty());
        assertTrue(store.identify(ENIT, supcomPdf).isEmpty());
    }
}
