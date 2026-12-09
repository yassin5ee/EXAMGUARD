package tn.supcom.examguard.api.copies;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.WebApplicationException;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;

import java.io.IOException;
import java.io.InputStream;

/** Limits PDF input at the HTTP boundary, before it reaches the marking engine. */
public final class ExamPdfInput {
    private static final int MAX_PAGES = 50;

    private ExamPdfInput() {
    }

    public static byte[] read(InputStream body) {
        if (body == null) {
            throw new BadRequestException("Document manquant");
        }
        byte[] bytes;
        try {
            bytes = body.readNBytes(PdfFingerprint.MAX_PDF_BYTES + 1);
        } catch (IOException e) {
            throw new BadRequestException("Lecture du document impossible");
        }
        if (bytes.length > PdfFingerprint.MAX_PDF_BYTES) {
            throw new WebApplicationException("Document de plus de 20 Mio", 413);
        }
        if (bytes.length == 0) {
            throw new BadRequestException("Document manquant");
        }
        return bytes;
    }

    public static void validateSource(byte[] pdf) {
        try (PDDocument document = loadWithHeader(pdf)) {
            validateSource(document);
        } catch (IOException e) {
            throw new BadRequestException("PDF illisible ou chiffre");
        }
    }

    public static Source readSource(InputStream body) {
        byte[] pdf = read(body);
        try (PDDocument document = loadWithHeader(pdf)) {
            validateSource(document);
            try {
                return new Source(pdf, PdfFingerprint.normalizedTextSha256(document));
            } catch (IOException e) {
                throw new WebApplicationException("Le sujet ne peut pas etre marque.", e, 422);
            }
        } catch (IOException e) {
            throw new BadRequestException("PDF illisible ou chiffre");
        }
    }

    private static PDDocument loadWithHeader(byte[] pdf) throws IOException {
        if (pdf.length < 5 || pdf[0] != '%' || pdf[1] != 'P' || pdf[2] != 'D' || pdf[3] != 'F' || pdf[4] != '-') {
            throw new BadRequestException("Signature PDF manquante");
        }
        return Loader.loadPDF(pdf);
    }

    private static void validateSource(PDDocument document) {
        int pages = document.getNumberOfPages();
        if (document.isEncrypted() || pages < 1 || pages > MAX_PAGES) {
            throw new BadRequestException("Un PDF non chiffre de 1 a 50 pages est requis");
        }
    }

    public static final class Source {
        private final byte[] bytes;
        private final String textSha256;

        private Source(byte[] bytes, String textSha256) {
            this.bytes = bytes;
            this.textSha256 = textSha256;
        }

        public byte[] bytes() {
            return bytes;
        }

        public String textSha256() {
            return textSha256;
        }
    }
}
