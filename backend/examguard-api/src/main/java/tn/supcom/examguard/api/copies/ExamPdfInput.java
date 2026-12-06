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
        if (pdf.length < 5 || pdf[0] != '%' || pdf[1] != 'P' || pdf[2] != 'D' || pdf[3] != 'F' || pdf[4] != '-') {
            throw new BadRequestException("Signature PDF manquante");
        }
        try (PDDocument document = Loader.loadPDF(pdf)) {
            int pages = document.getNumberOfPages();
            if (document.isEncrypted() || pages < 1 || pages > MAX_PAGES) {
                throw new BadRequestException("Un PDF non chiffre de 1 a 50 pages est requis");
            }
        } catch (IOException e) {
            throw new BadRequestException("PDF illisible ou chiffre");
        }
    }
}
