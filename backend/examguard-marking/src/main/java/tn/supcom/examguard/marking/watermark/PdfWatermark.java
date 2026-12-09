package tn.supcom.examguard.marking.watermark;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.util.Matrix;
import org.apache.pdfbox.contentstream.operator.Operator;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdfparser.PDFStreamParser;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationLink;
import org.apache.pdfbox.pdmodel.graphics.color.PDDeviceGray;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.apache.pdfbox.pdmodel.graphics.image.LosslessFactory;
import tn.supcom.examguard.marking.seal.PngSeal;

import javax.crypto.SecretKey;
import java.awt.Color;
import java.awt.Font;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.zip.DeflaterOutputStream;

/** F-10: lossless header on every page, plus the mandatory visible distribution notice. */
public final class PdfWatermark {
    public static final String NOTICE = "Exemplaire individualisé – diffusion restreinte";
    private static final int MAX_PDF_BYTES = 20 * 1024 * 1024;
    private static final int MAX_PAGES = 50;
    private static final float FOOTER_HEIGHT = 20;
    private static final float SIDE_MARGIN = 16;
    private static final int MAX_IMAGE_CANDIDATES = 4;

    private PdfWatermark() { }

    public static byte[] embed(byte[] pdf, SecretKey markingKey, UUID examId)
            throws IOException, GeneralSecurityException {
        return embed(pdf, markingKey, examId, null);
    }

    public static byte[] embed(byte[] pdf, SecretKey markingKey, UUID examId, byte[] sealPng)
            throws IOException, GeneralSecurityException {
        return prepare(markingKey, examId).embed(pdf, sealPng);
    }

    public static Prepared prepare(SecretKey markingKey, UUID examId) throws IOException, GeneralSecurityException {
        BufferedImage marked = ExamWatermark.embed(institutionalBanner(), markingKey, examId);
        return new Prepared(markingKey, WatermarkCode.derive(markingKey, examId),
                compressGray(marked), compressGray(footerImage()));
    }

    // LosslessFactory's grayscale path converts samples through getRGB(), applying
    // a gamma conversion that can destroy small QIM changes. Encode DeviceGray samples
    // directly with FlateDecode instead.
    private static GrayImage compressGray(BufferedImage image) throws IOException {
        var compressed = new ByteArrayOutputStream();
        try (var deflater = new DeflaterOutputStream(compressed)) {
            for (int y = 0; y < image.getHeight(); y++) {
                for (int x = 0; x < image.getWidth(); x++) {
                    deflater.write(image.getRaster().getSample(x, y, 0));
                }
            }
        }
        return new GrayImage(image.getWidth(), image.getHeight(), compressed.toByteArray());
    }

    /** A recovered code is an exam-level clue only. Conflicting page codes cause abstention. */
    public static Optional<ExamWatermark.Detection> detect(byte[] pdf, SecretKey markingKey)
            throws GeneralSecurityException {
        try {
            return scan(pdf, markingKey);
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    /** Preserve a conflict or parser error across multiple key-version attempts. */
    public static Optional<ExamWatermark.Detection> scan(byte[] pdf, SecretKey markingKey)
            throws GeneralSecurityException, IOException {
        try (PDDocument document = load(pdf)) {
            Map<Object, Optional<ExamWatermark.Detection>> cache = new HashMap<>();
            ExamWatermark.Detection found = null;
            for (PDPage page : document.getPages()) {
                var result = detectPage(page, markingKey, cache);
                if (result.isEmpty()) continue;
                if (found != null && found.code() != result.get().code()) {
                    throw new IOException("Conflicting exam watermarks");
                }
                if (found == null || result.get().agreement() < found.agreement()) found = result.get();
            }
            return Optional.ofNullable(found);
        }
    }

    private static Optional<ExamWatermark.Detection> detectPage(PDPage page, SecretKey key,
            Map<Object, Optional<ExamWatermark.Detection>> cache) throws IOException, GeneralSecurityException {
        var resources = page.getResources();
        if (resources == null) return Optional.empty();
        ExamWatermark.Detection found = null;
        int candidates = 0;
        Object previous = null;
        // Only consider images actually invoked by direct Do operators, not unused resources.
        for (Object token : new PDFStreamParser(page).parse()) {
            if (token instanceof Operator op && "Do".equals(op.getName()) && previous instanceof COSName name
                    && resources.isImageXObject(name)) {
                var image = (PDImageXObject) resources.getXObject(name);
                if (image.getWidth() == ExamWatermark.WIDTH && image.getHeight() == ExamWatermark.HEIGHT
                        && image.getBitsPerComponent() == 8 && !image.isStencil()) {
                    if (++candidates > MAX_IMAGE_CANDIDATES) throw new IOException("Too many candidate banners");
                    var detection = cache.get(image.getCOSObject());
                    if (detection == null) {
                        var raw = image.getRawRaster();
                        BufferedImage banner;
                        if (image.getColorSpace().getNumberOfComponents() == 1 && raw.getNumBands() == 1) {
                            banner = new BufferedImage(image.getWidth(), image.getHeight(), BufferedImage.TYPE_BYTE_GRAY);
                            banner.getRaster().setRect(raw);
                        } else {
                            banner = image.getImage();
                        }
                        detection = ExamWatermark.detect(banner, key);
                        cache.put(image.getCOSObject(), detection);
                    }
                    if (detection.isPresent()) {
                        if (found != null && found.code() != detection.get().code()) {
                            throw new IOException("Conflicting exam watermarks");
                        }
                        if (found == null || detection.get().agreement() < found.agreement()) found = detection.get();
                    }
                }
            }
            previous = token;
        }
        return Optional.ofNullable(found);
    }

    // Reserve the two bands inside the existing CropBox. Scale the original
    // content uniformly so text remains searchable and word spacing stays proportional.
    private static void addMargins(PDDocument document, PDPage page, PDImageXObject header, PDImageXObject footer,
                                   PDImageXObject seal)
            throws IOException {
        PDRectangle original = page.getCropBox();
        float x = original.getLowerLeftX(), y = original.getLowerLeftY();
        float width = original.getWidth(), height = original.getHeight();
        if (page.getRotation() != 0 || !Float.isFinite(width) || !Float.isFinite(height)
                || !Float.isFinite(x) || !Float.isFinite(y)
                || width < 200 || height < 100 || width > 2000 || height > 2000
                || page.getUserUnit() != 1) {
            throw new IOException("Unsupported PDF page geometry for watermark");
        }
        float bannerWidth = width - 2 * SIDE_MARGIN;
        float bannerHeight = bannerWidth * ExamWatermark.HEIGHT / ExamWatermark.WIDTH;
        float top = bannerHeight + 12;
        float bottom = seal == null ? FOOTER_HEIGHT : 62;
        float scale = (height - top - bottom) / height;
        if (scale < 0.70f) throw new IOException("Insufficient space for watermark");
        float dx = (1 - scale) * (x + width / 2), dy = (1 - scale) * y + bottom;
        // Link rectangles are in page coordinates, outside the content stream.
        for (var annotation : page.getAnnotations()) {
            if (!(annotation instanceof PDAnnotationLink link) || link.getRectangle() == null
                    || link.getQuadPoints() != null || link.getAppearance() != null) {
                throw new IOException("Unsupported PDF annotation for watermark");
            }
            var rect = link.getRectangle();
            link.setRectangle(new PDRectangle(scale * rect.getLowerLeftX() + dx, scale * rect.getLowerLeftY() + dy,
                    scale * rect.getWidth(), scale * rect.getHeight()));
        }
        try (var clip = new PDPageContentStream(document, page, PDPageContentStream.AppendMode.PREPEND, true)) {
            clip.transform(new Matrix(scale, 0, 0, scale, dx, dy));
            clip.addRect(x, y, width, height);
            clip.clip();
        }
        try (var stream = new PDPageContentStream(document, page, PDPageContentStream.AppendMode.APPEND, true, true)) {
            stream.drawImage(header, x + SIDE_MARGIN, y + height - top + 6, bannerWidth, bannerHeight);
            if (seal == null) {
                stream.drawImage(footer, x + SIDE_MARGIN, y + 2, bannerWidth, FOOTER_HEIGHT - 4);
            } else {
                stream.drawImage(footer, x + SIDE_MARGIN, y + 23, bannerWidth - 60, FOOTER_HEIGHT - 4);
                stream.drawImage(seal, x + width - SIDE_MARGIN - 50, y + 6, 50, 50);
            }
        }
    }

    /** Project-supplied generic institutional banner; no external image or font dependency. */
    public static BufferedImage institutionalBanner() {
        BufferedImage image = new BufferedImage(ExamWatermark.WIDTH, ExamWatermark.HEIGHT, BufferedImage.TYPE_BYTE_GRAY);
        var g = image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(new Color(228, 228, 228));
            g.fillRect(0, 0, image.getWidth(), image.getHeight());
            g.setColor(new Color(84, 84, 84));
            g.drawRect(4, 4, image.getWidth() - 9, image.getHeight() - 9);
            g.fillRect(32, 28, 12, 136);
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 58));
            g.drawString("ExamGuard", 66, 88);
            g.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 29));
            g.drawString("SUP’COM  |  Distribution sécurisée des examens", 68, 140);
        } finally {
            g.dispose();
        }
        return image;
    }

    private static BufferedImage footerImage() {
        BufferedImage image = new BufferedImage(1600, 48, BufferedImage.TYPE_BYTE_GRAY);
        var g = image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(Color.WHITE);
            g.fillRect(0, 0, image.getWidth(), image.getHeight());
            g.setColor(Color.DARK_GRAY);
            g.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 29));
            g.drawString(NOTICE, (image.getWidth() - g.getFontMetrics().stringWidth(NOTICE)) / 2, 34);
        } finally {
            g.dispose();
        }
        return image;
    }

    private static PDDocument load(byte[] pdf) throws IOException {
        if (pdf.length == 0 || pdf.length > MAX_PDF_BYTES) throw new IOException("PDF size out of bounds");
        PDDocument document = Loader.loadPDF(pdf);
        if (document.isEncrypted() || document.getNumberOfPages() < 1 || document.getNumberOfPages() > MAX_PAGES) {
            document.close();
            throw new IOException("Expected an unencrypted PDF with 1 to 50 pages");
        }
        return document;
    }

    /** Session images shared as encoded bytes, with fresh PDFBox objects for each output PDF. */
    public static final class Prepared {
        private final SecretKey markingKey;
        private final long expected;
        private final GrayImage header;
        private final GrayImage footer;

        private Prepared(SecretKey markingKey, long expected, GrayImage header, GrayImage footer) {
            this.markingKey = markingKey;
            this.expected = expected;
            this.header = header;
            this.footer = footer;
        }

        public byte[] embed(byte[] pdf, byte[] sealPng) throws IOException, GeneralSecurityException {
            try (PDDocument document = load(pdf); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                if (!document.getSignatureDictionaries().isEmpty()) {
                    throw new IOException("Signed input PDF cannot be modified");
                }
                PDImageXObject headerImage = header.inDocument(document);
                PDImageXObject footerImage = footer.inDocument(document);
                var seal = sealPng == null ? null : LosslessFactory.createFromImage(document,
                        PngSeal.read(sealPng).orElseThrow(() -> new IOException("Invalid seal PNG")));
                int remaining = document.getNumberOfPages();
                for (PDPage page : document.getPages()) {
                    addMargins(document, page, headerImage, footerImage, --remaining == 0 ? seal : null);
                }
                document.save(output);
                byte[] result = output.toByteArray();
                verifySerializedWatermark(result);
                return result;
            }
        }

        private void verifySerializedWatermark(byte[] pdf) throws IOException, GeneralSecurityException {
            try (PDDocument saved = load(pdf)) {
                Map<Object, Optional<ExamWatermark.Detection>> cache = new HashMap<>();
                for (PDPage page : saved.getPages()) {
                    if (detectPage(page, markingKey, cache).filter(d -> d.code() == expected).isEmpty()) {
                        throw new IOException("Serialized page watermark verification failed");
                    }
                }
            }
        }
    }

    private record GrayImage(int width, int height, byte[] compressed) {
        private PDImageXObject inDocument(PDDocument document) throws IOException {
            return new PDImageXObject(document, new ByteArrayInputStream(compressed),
                    COSName.FLATE_DECODE, width, height, 8, PDDeviceGray.INSTANCE);
        }
    }
}
