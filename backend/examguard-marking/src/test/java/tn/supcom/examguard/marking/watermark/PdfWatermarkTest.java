package tn.supcom.examguard.marking.watermark;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationLink;
import org.apache.pdfbox.rendering.PDFRenderer;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import java.awt.image.BufferedImage;
import org.junit.jupiter.api.Test;
import tn.supcom.examguard.marking.fingerprint.FingerprintCode;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;

import javax.crypto.SecretKey;
import java.io.ByteArrayOutputStream;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PdfWatermarkTest {
    private static final SecretKey KEY = ExamWatermarkTest.KEY;
    private static final UUID EXAM = ExamWatermarkTest.EXAM;

    @Test
    void sameExamMarkDifferentFingerprintsWithUnchangedText() throws Exception {
        byte[] original = sample();
        long fp1 = FingerprintCode.derive(KEY, EXAM, UUID.randomUUID());
        long fp2 = FingerprintCode.derive(KEY, EXAM, UUID.randomUUID());
        byte[] a = PdfWatermark.embed(PdfFingerprint.embed(original, fp1), KEY, EXAM);
        byte[] b = PdfWatermark.embed(PdfFingerprint.embed(original, fp2), KEY, EXAM);
        byte[] c = PdfWatermark.embed(original, KEY, ExamWatermarkTest.OTHER);
        assertEquals(WatermarkCode.derive(KEY, EXAM), PdfWatermark.detect(a, KEY).orElseThrow().code());
        assertEquals(PdfWatermark.detect(a, KEY).orElseThrow().code(), PdfWatermark.detect(b, KEY).orElseThrow().code());
        assertNotEquals(PdfWatermark.detect(a, KEY).orElseThrow().code(), PdfWatermark.detect(c, KEY).orElseThrow().code());
        assertEquals(fp1, PdfFingerprint.detect(original, a).orElseThrow().code());
        assertEquals(fp2, PdfFingerprint.detect(original, b).orElseThrow().code());
        assertEquals(PdfFingerprint.textSha256(original), PdfFingerprint.textSha256(a));
        assertTrue(PdfWatermark.detect(original, KEY).isEmpty());
        try (var document = Loader.loadPDF(a); var result = new ByteArrayOutputStream()) {
            assertEquals(4, document.getNumberOfPages());
            document.getDocumentInformation().setTitle("Réenregistrement");
            document.save(result);
            assertEquals(WatermarkCode.derive(KEY, EXAM), PdfWatermark.detect(result.toByteArray(), KEY).orElseThrow().code());
        }
    }

    @Test
    void serializedHeaderPreservesEverySampleAndQualityThresholds() throws Exception {
        var original = PdfWatermark.institutionalBanner();
        var expected = ExamWatermark.embed(original, KEY, EXAM);
        try (var saved = Loader.loadPDF(PdfWatermark.embed(sample(), KEY, EXAM))) {
            var resources = saved.getPage(0).getResources();
            for (var name : resources.getXObjectNames()) {
                if (resources.getXObject(name) instanceof PDImageXObject image
                        && image.getHeight() == ExamWatermark.HEIGHT) {
                    var restored = new BufferedImage(image.getWidth(), image.getHeight(), BufferedImage.TYPE_BYTE_GRAY);
                    restored.getRaster().setRect(image.getRawRaster());
                    assertEquals(Double.POSITIVE_INFINITY, ExamWatermarkTest.psnr(expected, restored));
                    assertTrue(ExamWatermarkTest.psnr(original, restored) >= 42);
                    assertTrue(ExamWatermarkTest.ssim(original, restored) >= 0.98);
                    return;
                }
            }
            fail("Missing serialized exam banner");
        }
    }

    @Test
    void individualPageStillCarriesExamMark() throws Exception {
        byte[] marked = PdfWatermark.embed(sample(), KEY, EXAM);
        try (var input = Loader.loadPDF(marked); var output = new PDDocument(); var bytes = new ByteArrayOutputStream()) {
            output.importPage(input.getPage(2));
            output.save(bytes);
            assertEquals(WatermarkCode.derive(KEY, EXAM), PdfWatermark.detect(bytes.toByteArray(), KEY).orElseThrow().code());
        }
    }

    @Test
    void conflictingExamMarksAreNotIdentified() throws Exception {
        byte[] a = PdfWatermark.embed(sample(), KEY, EXAM);
        byte[] b = PdfWatermark.embed(sample(), KEY, ExamWatermarkTest.OTHER);
        try (var first = Loader.loadPDF(a); var second = Loader.loadPDF(b);
             var output = new PDDocument(); var bytes = new ByteArrayOutputStream()) {
            output.importPage(first.getPage(0));
            output.importPage(second.getPage(0));
            output.save(bytes);
            assertTrue(PdfWatermark.detect(bytes.toByteArray(), KEY).isEmpty());
        }
    }

    @Test
    void preservesA4AndSeparatesHeaderBodyAndFooter() throws Exception {
        try (var pdf = new PDDocument(); var bytes = new ByteArrayOutputStream()) {
            var sheet = new PDPage(PDRectangle.A4);
            pdf.addPage(sheet);
            try (var stream = new PDPageContentStream(pdf, sheet)) {
                stream.addRect(0, 0, sheet.getCropBox().getWidth(), sheet.getCropBox().getHeight());
                stream.fill();
            }
            var link = new PDAnnotationLink();
            link.setRectangle(new PDRectangle(50, 100, 100, 20));
            sheet.getAnnotations().add(link);
            pdf.save(bytes);
            try (var saved = Loader.loadPDF(PdfWatermark.embed(bytes.toByteArray(), KEY, EXAM))) {
                var page = saved.getPage(0);
                assertEquals(PDRectangle.A4.getHeight(), page.getMediaBox().getHeight(), 0.01);
                assertEquals(PDRectangle.A4.getWidth(), page.getCropBox().getWidth(), 0.01);
                var image = new PDFRenderer(saved).renderImage(0);
                int x = image.getWidth() / 2;
                assertTrue((image.getRGB(x, 30) & 255) < 250);
                assertEquals(255, image.getRGB(x, 76) & 255);
                assertEquals(0, image.getRGB(x, 90) & 255);
                assertEquals(0, image.getRGB(x, image.getHeight() - 25) & 255);
                assertEquals(255, image.getRGB(x, image.getHeight() - 18) & 255);
                boolean notice = false;
                for (int y = image.getHeight() - 16; y < image.getHeight(); y++) {
                    for (int col = 0; col < image.getWidth(); col++) {
                        if ((image.getRGB(col, y) & 255) < 150) notice = true;
                    }
                }
                assertTrue(notice);
                var moved = page.getAnnotations().getFirst().getRectangle();
                assertTrue(moved.getLowerLeftX() > 50);
                assertEquals(20 + moved.getWidth(), moved.getLowerLeftY(), 0.01);
            }
        }
    }

    private static byte[] sample() throws Exception {
        try (var pdf = new PDDocument(); var bytes = new ByteArrayOutputStream()) {
            var font = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
            for (int page = 0; page < 4; page++) {
                var sheet = new PDPage();
                pdf.addPage(sheet);
                try (var content = new PDPageContentStream(pdf, sheet)) {
                    content.beginText();
                    content.setFont(font, 11);
                    content.setLeading(18);
                    content.newLineAtOffset(45, 700);
                    for (int line = 0; line < 8; line++) {
                        content.showText("Question " + (page * 8 + line + 1)
                                + " all answers should explain your reasoning in clear steps for this written exam.");
                        content.newLine();
                    }
                    content.endText();
                }
            }
            pdf.save(bytes);
            return bytes.toByteArray();
        }
    }
}
