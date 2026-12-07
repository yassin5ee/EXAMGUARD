package tn.supcom.examguard.marking.seal;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.contentstream.operator.Operator;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdfparser.PDFStreamParser;
import org.apache.pdfbox.pdmodel.graphics.color.PDDeviceRGB;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;

import java.awt.image.BufferedImage;
import java.io.IOException;
import java.util.Optional;

/** Read only a single drawn, lossless DeviceRGB image on the last page. */
public final class PdfSeal {
    private PdfSeal() { }

    public static Optional<BufferedImage> extract(byte[] pdf) {
        if (pdf.length == 0 || pdf.length > 20 * 1024 * 1024) return Optional.empty();
        try (var doc = Loader.loadPDF(pdf)) {
            int pages = doc.getNumberOfPages();
            if (doc.isEncrypted() || pages < 1 || pages > 50) return Optional.empty();
            var page = doc.getPage(pages - 1);
            var resources = page.getResources();
            if (resources == null) return Optional.empty();
            BufferedImage result = null;
            Object previous = null;
            var parser = new PDFStreamParser(page);
            for (Object token; (token = parser.parseNextToken()) != null; previous = token) {
                if (!(token instanceof Operator op) || !"Do".equals(op.getName())
                        || !(previous instanceof COSName name) || !resources.isImageXObject(name)) continue;
                var image = (PDImageXObject) resources.getXObject(name);
                if (image.getWidth() != PngSeal.SIZE || image.getHeight() != PngSeal.SIZE
                        || image.getBitsPerComponent() != 8 || image.isStencil()
                        || !(image.getColorSpace() instanceof PDDeviceRGB)
                        || !COSName.FLATE_DECODE.equals(image.getCOSObject().getDictionaryObject(COSName.FILTER))) continue;
                if (result != null) return Optional.empty();
                try (var input = image.createInputStream()) {
                    byte[] rgb = input.readNBytes(PngSeal.CHANNELS + 1);
                    if (rgb.length != PngSeal.CHANNELS) return Optional.empty();
                    result = new BufferedImage(PngSeal.SIZE, PngSeal.SIZE, BufferedImage.TYPE_INT_RGB);
                    int[] samples = new int[rgb.length];
                    for (int i = 0; i < rgb.length; i++) samples[i] = Byte.toUnsignedInt(rgb[i]);
                    result.getRaster().setPixels(0, 0, PngSeal.SIZE, PngSeal.SIZE, samples);
                }
            }
            return Optional.ofNullable(result);
        } catch (IOException | IllegalArgumentException malformed) {
            return Optional.empty();
        }
    }
}
