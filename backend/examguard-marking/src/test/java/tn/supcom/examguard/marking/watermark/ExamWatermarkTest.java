package tn.supcom.examguard.marking.watermark;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import javax.imageio.ImageIO;
import java.io.ByteArrayOutputStream;
import javax.crypto.spec.SecretKeySpec;
import java.awt.image.BufferedImage;
import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ExamWatermarkTest {
    static final UUID EXAM = UUID.fromString("12345678-1234-5678-1234-567812345678");
    static final UUID OTHER = UUID.fromString("87654321-4321-8765-4321-876543218765");
    static final SecretKey KEY = key(0);

    static SecretKey key(int shift) {
        byte[] bytes = new byte[32];
        for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) (i + shift);
        return new SecretKeySpec(bytes, "HmacSHA256");
    }

    @Test
    void independentHmacAndCrcVector() throws Exception {
        long code = WatermarkCode.derive(KEY, EXAM);
        // Python hashlib / hmac / binascii.crc_hqx, independent of the Java implementation.
        assertEquals(0x0d387e5d714cL, code);
        assertTrue(WatermarkCode.matches(KEY, EXAM, code));
        assertFalse(WatermarkCode.matches(KEY, OTHER, code));
        assertFalse(WatermarkCode.matches(key(1), EXAM, code));
        assertFalse(WatermarkCode.isValid(-1));
        for (int bit = 0; bit < 48; bit++) assertFalse(WatermarkCode.isValid(code ^ (1L << bit)));
    }

    @Test
    void independentPermutationVector() throws Exception {
        int[] permutation = ExamWatermark.permutation(KEY);
        assertEquals(1200, Arrays.stream(permutation).distinct().count());
        assertArrayEquals(new int[]{954, 795, 164, 239, 195, 551, 561, 1088, 662, 83, 426, 887},
                Arrays.copyOf(permutation, 12));
        assertArrayEquals(permutation, ExamWatermark.permutation(KEY));
        assertFalse(Arrays.equals(permutation, ExamWatermark.permutation(key(1))));
    }

    @Test
    void blindDecodingAndDifferentExams() throws Exception {
        BufferedImage original = PdfWatermark.institutionalBanner();
        BufferedImage marked = ExamWatermark.embed(original, KEY, EXAM);
        long expected = WatermarkCode.derive(KEY, EXAM);
        var result = ExamWatermark.detect(marked, KEY).orElseThrow();
        assertEquals(expected, result.code());
        assertTrue(result.agreement() > 0.95);
        assertNotEquals(expected, ExamWatermark.detect(ExamWatermark.embed(original, KEY, OTHER), KEY)
                .orElseThrow().code());
        assertFalse(ExamWatermark.detect(marked, key(1)).filter(d -> d.code() == expected).isPresent());
        assertTrue(ExamWatermark.detect(original, KEY).isEmpty());
        assertTrue(ExamWatermark.detect(new BufferedImage(10, 10, BufferedImage.TYPE_BYTE_GRAY), KEY).isEmpty());
        assertTrue(psnr(original, marked) >= 42);
        assertTrue(ssim(original, marked) >= 0.98);
    }

    @Test
    void readsCroppedImagesAndRejectsUnrelatedInputs() throws Exception {
        var marked = ExamWatermark.embed(PdfWatermark.institutionalBanner(), KEY, EXAM);
        for (String format : new String[]{"png", "jpeg"}) {
            var bytes = new ByteArrayOutputStream();
            assertTrue(ImageIO.write(marked, format, bytes));
            var banner = ExamWatermark.readBanner(bytes.toByteArray()).orElseThrow();
            assertEquals(WatermarkCode.derive(KEY, EXAM), ExamWatermark.detect(banner, KEY).orElseThrow().code());
        }
        var square = new ByteArrayOutputStream();
        ImageIO.write(new BufferedImage(400, 400, BufferedImage.TYPE_BYTE_GRAY), "png", square);
        assertTrue(ExamWatermark.readBanner(square.toByteArray()).isEmpty());
        assertTrue(ExamWatermark.readBanner(new byte[]{1, 2, 3}).isEmpty());
    }

    static double psnr(BufferedImage a, BufferedImage b) {
        double error = 0;
        for (int y = 0; y < a.getHeight(); y++) {
            for (int x = 0; x < a.getWidth(); x++) {
                double delta = a.getRaster().getSample(x, y, 0) - b.getRaster().getSample(x, y, 0);
                error += delta * delta;
            }
        }
        return 10 * Math.log10(255.0 * 255 / (error / (a.getWidth() * a.getHeight())));
    }

    // Mean SSIM over non-overlapping 8x8 windows, grayscale dynamic range 255.
    static double ssim(BufferedImage a, BufferedImage b) {
        double score = 0;
        int windows = 0;
        double c1 = Math.pow(0.01 * 255, 2), c2 = Math.pow(0.03 * 255, 2);
        for (int y = 0; y < a.getHeight(); y += 8) {
            for (int x = 0; x < a.getWidth(); x += 8) {
                double sx = 0, sy = 0, xx = 0, yy = 0, xy = 0;
                for (int r = 0; r < 8; r++) {
                    for (int c = 0; c < 8; c++) {
                        double v = a.getRaster().getSample(x + c, y + r, 0);
                        double w = b.getRaster().getSample(x + c, y + r, 0);
                        sx += v; sy += w; xx += v*v; yy += w*w; xy += v*w;
                    }
                }
                double mx = sx / 64, my = sy / 64;
                double vx = xx / 64 - mx*mx, vy = yy / 64 - my*my, cov = xy / 64 - mx*my;
                score += (2*mx*my + c1) * (2*cov + c2)
                        / ((mx*mx + my*my + c1) * (vx + vy + c2));
                windows++;
            }
        }
        return score / windows;
    }
}
