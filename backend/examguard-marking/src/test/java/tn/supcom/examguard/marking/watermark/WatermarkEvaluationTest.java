package tn.supcom.examguard.marking.watermark;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.IIOImage;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.HashSet;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Reproducible synthetic evaluation. It does not replace the real acceptance corpus. */
@EnabledIfSystemProperty(named = "examguard.watermark.evaluate", matches = "true")
class WatermarkEvaluationTest {
    @Test
    void evaluateSyntheticCorpus() throws Exception {
        String[] names = {"intact", "JPEG Q70", "scale 50%", "scale 200%", "Gaussian sigma=3", "PNG"};
        int[] successes = new int[names.length], undecoded = new int[names.length];
        double[] bitErrors = new double[names.length];
        double[] psnr = new double[names.length], ssim = new double[names.length];
        double minPsnr = Double.POSITIVE_INFINITY, minSsim = 1;
        Set<Long> expectedCodes = new HashSet<>();
        for (int i = 0; i < 20; i++) {
            UUID id = new UUID(1, i + 1);
            long code = WatermarkCode.derive(ExamWatermarkTest.KEY, id);
            expectedCodes.add(code);
            var original = banner(i);
            var marked = ExamWatermark.embed(original, ExamWatermarkTest.KEY, id);
            minPsnr = Math.min(minPsnr, ExamWatermarkTest.psnr(original, marked));
            minSsim = Math.min(minSsim, ExamWatermarkTest.ssim(original, marked));
            var variants = new BufferedImage[]{marked, jpeg(marked), resize(marked, 0.5), resize(marked, 2),
                    noise(marked, i), png(marked)};
            for (int j = 0; j < variants.length; j++) {
                var normalized = ExamWatermark.normalized(variants[j]);
                psnr[j] += ExamWatermarkTest.psnr(original, normalized) / 20;
                ssim[j] += ExamWatermarkTest.ssim(original, normalized) / 20;
                var raw = ExamWatermark.decode(variants[j], ExamWatermarkTest.KEY);
                if (raw.isEmpty()) {
                    undecoded[j]++;
                    continue;
                }
                bitErrors[j] += Long.bitCount(code ^ raw.get().code()) / 48.0;
                if (raw.get().code() == code) successes[j]++;
            }
        }
        int crcOnly = 0, falseAttribution = 0;
        for (int i = 20; i < 1020; i++) {
            var result = ExamWatermark.detect(banner(i), ExamWatermarkTest.KEY);
            if (result.isPresent()) {
                crcOnly++;
                if (expectedCodes.contains(result.get().code())) falseAttribution++;
            }
        }
        System.out.printf(Locale.ROOT, "Synthetic corpus: min PSNR=%.2f dB, min SSIM=%.5f%n", minPsnr, minSsim);
        for (int j = 0; j < names.length; j++) {
            System.out.printf(Locale.ROOT, "%s: %d/20, mean BER=%.4f (%d undecoded), PSNR=%.2f, SSIM=%.5f%n",
                    names[j], successes[j], bitErrors[j] / Math.max(1, 20 - undecoded[j]), undecoded[j], psnr[j], ssim[j]);
        }
        System.out.printf("Negative corpus: CRC-valid=%d/1000, matches among 20 registered codes=%d/1000%n",
                crcOnly, falseAttribution);
        assertEquals(20, successes[0]);
        assertEquals(20, successes[5]);
        assertTrue(minPsnr >= 42);
        assertTrue(minSsim >= 0.98);
        assertEquals(0, falseAttribution);
        // The other transformations are experimental targets, not assertions of compliance.
    }

    private static BufferedImage banner(int variant) {
        var image = PdfWatermark.institutionalBanner();
        // Vary texture, gradient and exam heading deterministically.
        var r = image.getRaster();
        for (int y = 0; y < image.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                int sample = r.getSample(x, y, 0);
                double modulation = 5 * Math.sin((x + variant * 13) / (30.0 + variant % 17))
                        + 3 * Math.cos((y + variant) / 9.0);
                r.setSample(x, y, 0, Math.clamp((int) Math.round(sample + modulation), 0, 255));
            }
        }
        return image;
    }

    private static BufferedImage resize(BufferedImage image, double factor) {
        BufferedImage result = new BufferedImage((int) (image.getWidth() * factor),
                (int) (image.getHeight() * factor), BufferedImage.TYPE_BYTE_GRAY);
        Graphics2D g = result.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g.drawImage(image, 0, 0, result.getWidth(), result.getHeight(), null);
        } finally {
            g.dispose();
        }
        return result;
    }

    private static BufferedImage noise(BufferedImage image, int seed) {
        Random random = new Random(seed);
        BufferedImage result = new BufferedImage(image.getWidth(), image.getHeight(), BufferedImage.TYPE_BYTE_GRAY);
        for (int y = 0; y < image.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                int v = (int) Math.round(image.getRaster().getSample(x, y, 0) + random.nextGaussian() * 3);
                result.getRaster().setSample(x, y, 0, Math.clamp(v, 0, 255));
            }
        }
        return result;
    }

    private static BufferedImage jpeg(BufferedImage image) throws Exception {
        var writer = ImageIO.getImageWritersByFormatName("jpeg").next();
        try (var bytes = new ByteArrayOutputStream(); var output = ImageIO.createImageOutputStream(bytes)) {
            writer.setOutput(output);
            var params = writer.getDefaultWriteParam();
            params.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            params.setCompressionQuality(0.7f);
            writer.write(null, new IIOImage(image, null, null), params);
            output.flush();
            return ImageIO.read(new ByteArrayInputStream(bytes.toByteArray()));
        } finally {
            writer.dispose();
        }
    }

    private static BufferedImage png(BufferedImage image) throws Exception {
        var bytes = new ByteArrayOutputStream();
        ImageIO.write(image, "png", bytes);
        return ImageIO.read(new ByteArrayInputStream(bytes.toByteArray()));
    }
}
