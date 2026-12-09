package tn.supcom.examguard.api.copies;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class ExamPdfInputTest {
    @Test
    void readsOriginalBytesAndHashesNormalizedText() throws Exception {
        byte[] pdf = sourcePdf("Réseaux    et systèmes");

        var source = ExamPdfInput.readSource(new ByteArrayInputStream(pdf));

        assertArrayEquals(pdf, source.bytes());
        assertEquals(sha256("Réseaux et systèmes"), source.textSha256());
    }

    @Test
    void acceptsASourceWithoutExtractableTextAtUpload() throws Exception {
        var source = ExamPdfInput.readSource(new ByteArrayInputStream(sourcePdf("")));

        assertEquals(sha256(""), source.textSha256());
    }

    private static byte[] sourcePdf(String text) throws IOException {
        try (var document = new PDDocument(); var output = new ByteArrayOutputStream()) {
            var page = new PDPage();
            document.addPage(page);
            if (!text.isEmpty()) {
                try (var content = new PDPageContentStream(document, page)) {
                    content.beginText();
                    content.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                    content.newLineAtOffset(36, 700);
                    content.showText(text);
                    content.endText();
                }
            }
            document.save(output);
            return output.toByteArray();
        }
    }

    private static String sha256(String text) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(text.getBytes(StandardCharsets.UTF_8)));
    }
}
