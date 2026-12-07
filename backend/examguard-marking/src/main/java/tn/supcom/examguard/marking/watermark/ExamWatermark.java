package tn.supcom.examguard.marking.watermark;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.imageio.ImageIO;
import javax.imageio.stream.MemoryCacheImageInputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Optional;
import java.util.UUID;

/** Blind DWT-Haar / DCT / QIM watermark of Annex A.2, independent of PDF handling. */
public final class ExamWatermark {
    public static final int WIDTH = 1600;
    public static final int HEIGHT = 192;
    private static final int BLOCK = 8;
    private static final int PIXEL_BLOCK = 2 * BLOCK;
    private static final int COLS = WIDTH / PIXEL_BLOCK;
    private static final int BLOCK_COUNT = COLS * (HEIGHT / PIXEL_BLOCK);
    private static final int BITS = WatermarkCode.BIT_LENGTH;
    private static final int REPEATS = BLOCK_COUNT / BITS;
    private static final double STEP = 40.0;
    private static final double[][] BASIS = basis();

    private ExamWatermark() { }

    /** Input must be the canonical 1600x192 banner. The output is lossless 8-bit grayscale. */
    public static BufferedImage embed(BufferedImage banner, SecretKey key, UUID examId)
            throws GeneralSecurityException {
        if (banner.getWidth() != WIDTH || banner.getHeight() != HEIGHT) {
            throw new IllegalArgumentException("Expected a 1600 x 192 banner");
        }
        BufferedImage output = normalized(banner);
        long code = WatermarkCode.derive(key, examId);
        int[] permutation = permutation(key);
        for (int rank = 0; rank < BLOCK_COUNT; rank++) {
            int block = permutation[rank];
            int bit = (int) ((code >>> (BITS - 1 - rank % BITS)) & 1);
            double coefficient = coefficient(output, block);
            double offset = bit * STEP / 2;
            double target = STEP * Math.round((coefficient - offset) / STEP) + offset;
            update(output, block, target - coefficient);
        }
        if (detect(output, key).filter(result -> result.code() == code).isEmpty()) {
            throw new IllegalArgumentException("The banner cannot carry the watermark after rounding");
        }
        return output;
    }

    /** Limit dimensions before decompressing a user-supplied, tightly cropped banner. */
    public static Optional<BufferedImage> readBanner(byte[] encoded) {
        if (encoded.length == 0 || encoded.length > 10 * 1024 * 1024) return Optional.empty();
        try (var input = new MemoryCacheImageInputStream(new ByteArrayInputStream(encoded))) {
            var readers = ImageIO.getImageReaders(input);
            if (!readers.hasNext()) return Optional.empty();
            var reader = readers.next();
            try {
                String format = reader.getFormatName();
                if (!"PNG".equalsIgnoreCase(format) && !"JPEG".equalsIgnoreCase(format)) return Optional.empty();
                reader.setInput(input, true, true);
                if (!validSize(reader.getWidth(0), reader.getHeight(0))) return Optional.empty();
                return Optional.of(reader.read(0));
            } finally {
                reader.dispose();
            }
        } catch (IOException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static boolean validSize(int width, int height) {
        return width >= WIDTH / 4 && height >= HEIGHT / 4 && width <= WIDTH * 4 && height <= HEIGHT * 4
                && Math.abs((double) width / height / WIDTH * HEIGHT - 1) <= 0.02;
    }

    /** Cropped banner, possibly resized. CRC is an error check, not proof of identity. */
    public static Optional<Detection> detect(BufferedImage banner, SecretKey key) throws GeneralSecurityException {
        return decode(banner, key).filter(result -> WatermarkCode.isValid(result.code()));
    }

    // Package-private: the evaluation bench measures BER even if the CRC fails.
    static Optional<Detection> decode(BufferedImage banner, SecretKey key) throws GeneralSecurityException {
        if (banner == null || !validSize(banner.getWidth(), banner.getHeight())) return Optional.empty();
        BufferedImage normalized = normalized(banner);
        int[] permutation = permutation(key);
        int[] ones = new int[BITS];
        int[] zeros = new int[BITS];
        for (int rank = 0; rank < BLOCK_COUNT; rank++) {
            double c = coefficient(normalized, permutation[rank]);
            double d0 = Math.abs(c - STEP * Math.round(c / STEP));
            double d1 = Math.abs(c - (STEP * Math.round((c - STEP / 2) / STEP) + STEP / 2));
            if (d0 < d1) zeros[rank % BITS]++;
            else if (d1 < d0) ones[rank % BITS]++;
        }
        long code = 0;
        int total = 0;
        for (int i = 0; i < BITS; i++) {
            int majority = Math.max(ones[i], zeros[i]);
            if (majority <= REPEATS / 2) return Optional.empty();
            code = (code << 1) | (ones[i] > zeros[i] ? 1 : 0);
            total += majority;
        }
        return Optional.of(new Detection(code, (double) total / BLOCK_COUNT));
    }

    // Orthonormal Haar LL = sum of each 2x2 cell / 2. Only DCT coefficient (3,2)
    // changes; projecting onto its basis and adding the rank-one inverse update is
    // exactly equivalent to full forward DCT, substitution and inverse DCT/DWT.
    private static double coefficient(BufferedImage image, int block) {
        var raster = image.getRaster();
        int x0 = block % COLS * PIXEL_BLOCK;
        int y0 = block / COLS * PIXEL_BLOCK;
        double value = 0;
        for (int y = 0; y < BLOCK; y++) {
            for (int x = 0; x < BLOCK; x++) {
                double ll = (raster.getSample(x0 + 2*x, y0 + 2*y, 0)
                        + raster.getSample(x0 + 2*x + 1, y0 + 2*y, 0)
                        + raster.getSample(x0 + 2*x, y0 + 2*y + 1, 0)
                        + raster.getSample(x0 + 2*x + 1, y0 + 2*y + 1, 0)) / 2.0;
                value += ll * BASIS[y][x];
            }
        }
        return value;
    }

    private static void update(BufferedImage image, int block, double delta) {
        var raster = image.getRaster();
        int x0 = block % COLS * PIXEL_BLOCK;
        int y0 = block / COLS * PIXEL_BLOCK;
        for (int y = 0; y < BLOCK; y++) {
            for (int x = 0; x < BLOCK; x++) {
                double change = delta * BASIS[y][x] / 2.0;
                for (int dy = 0; dy < 2; dy++) {
                    for (int dx = 0; dx < 2; dx++) {
                        int px = x0 + 2*x + dx, py = y0 + 2*y + dy;
                        int value = (int) Math.round(raster.getSample(px, py, 0) + change);
                        raster.setSample(px, py, 0, Math.clamp(value, 0, 255));
                    }
                }
            }
        }
    }

    private static double[][] basis() {
        double[][] result = new double[BLOCK][BLOCK];
        for (int y = 0; y < BLOCK; y++) {
            for (int x = 0; x < BLOCK; x++) {
                result[y][x] = 0.25 * Math.cos(Math.PI * (2*y + 1) * 3 / 16)
                        * Math.cos(Math.PI * (2*x + 1) * 2 / 16);
            }
        }
        return result;
    }

    // v1: Fisher-Yates with unsigned 32-bit draws from HMAC-SHA256(key, uint64 BE counter)
    // starting at zero. Rejection sampling eliminates modulo bias.
    static int[] permutation(SecretKey markingKey) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(WatermarkCode.deriveKey(markingKey, "EG/wm-pos/v1"));
        int[] order = new int[BLOCK_COUNT];
        for (int i = 0; i < order.length; i++) order[i] = i;
        long counter = 0;
        ByteBuffer pool = ByteBuffer.allocate(0);
        for (int i = order.length - 1; i > 0; i--) {
            long range = i + 1L;
            long limit = (1L << 32) / range * range;
            long draw;
            do {
                if (pool.remaining() < 4) {
                    pool = ByteBuffer.wrap(mac.doFinal(ByteBuffer.allocate(8).putLong(counter++).array()));
                }
                draw = Integer.toUnsignedLong(pool.getInt());
            } while (draw >= limit);
            int j = (int) (draw % range);
            int swap = order[i];
            order[i] = order[j];
            order[j] = swap;
        }
        return order;
    }

    static BufferedImage normalized(BufferedImage image) {
        BufferedImage gray = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_BYTE_GRAY);
        var raster = gray.getRaster();
        if (image.getWidth() == WIDTH && image.getHeight() == HEIGHT
                && image.getType() == BufferedImage.TYPE_BYTE_GRAY) {
            raster.setRect(image.getRaster());
            return gray;
        }
        for (int y = 0; y < HEIGHT; y++) {
            double sy = Math.clamp((y + 0.5) * image.getHeight() / HEIGHT - 0.5, 0, image.getHeight() - 1);
            int y0 = (int) sy, y1 = Math.min(y0 + 1, image.getHeight() - 1);
            for (int x = 0; x < WIDTH; x++) {
                double sx = Math.clamp((x + 0.5) * image.getWidth() / WIDTH - 0.5, 0, image.getWidth() - 1);
                int x0 = (int) sx, x1 = Math.min(x0 + 1, image.getWidth() - 1);
                double top = gray(image, x0, y0) * (1 - (sx - x0)) + gray(image, x1, y0) * (sx - x0);
                double bottom = gray(image, x0, y1) * (1 - (sx - x0)) + gray(image, x1, y1) * (sx - x0);
                raster.setSample(x, y, 0, (int) Math.round(top * (1 - (sy - y0)) + bottom * (sy - y0)));
            }
        }
        return gray;
    }

    private static double gray(BufferedImage image, int x, int y) {
        if (image.getRaster().getNumBands() == 1 && image.getColorModel().getColorSpace().getType()
                == java.awt.color.ColorSpace.TYPE_GRAY && image.getSampleModel().getSampleSize(0) == 8) {
            return image.getRaster().getSample(x, y, 0);
        }
        int rgb = image.getRGB(x, y);
        return 0.299 * ((rgb >>> 16) & 255) + 0.587 * ((rgb >>> 8) & 255) + 0.114 * (rgb & 255);
    }

    public record Detection(long code, double agreement) { }
}
