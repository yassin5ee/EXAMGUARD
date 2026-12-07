package tn.supcom.examguard.marking.seal;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.imageio.ImageIO;
import javax.imageio.stream.MemoryCacheImageInputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Optional;
import java.util.UUID;

/** RGB samples in row-major order. Only the first 1384 shuffled positions carry data. */
public final class PngSeal {
    public static final int SIZE = 256;
    static final int CHANNELS = SIZE * SIZE * 3;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PngSeal() { }

    static int[] positions(SecretKey master, UUID exam, UUID copy) throws GeneralSecurityException {
        var stream = Cipher.getInstance("ChaCha20");
        stream.init(Cipher.ENCRYPT_MODE, SealManifest.derive(master, true, exam, copy),
                new ChaCha20ParameterSpec(new byte[12], 1));
        // Forward Fisher-Yates. The remaining suffix cannot change the selected prefix.
        int[] order = new int[CHANNELS];
        for (int i = 0; i < order.length; i++) order[i] = i;
        int[] selected = new int[SealManifest.FRAME * 8];
        var draws = ByteBuffer.allocate(0);
        byte[] zeros = new byte[1024];
        for (int i = 0; i < selected.length; i++) {
            int bound = CHANNELS - i;
            long limit = (1L << 32) / bound * bound;
            long draw;
            do {
                if (!draws.hasRemaining()) draws = ByteBuffer.wrap(stream.update(zeros));
                draw = Integer.toUnsignedLong(draws.getInt());
            } while (draw >= limit);
            int j = i + (int) (draw % bound);
            selected[i] = order[j];
            order[j] = order[i];
        }
        return selected;
    }

    public static BufferedImage embed(BufferedImage original, SealManifest manifest, SecretKey master,
                                      PrivateKey signingKey) throws GeneralSecurityException {
        if (!isRgb(original)) throw new IllegalArgumentException("Expected 256x256 RGB seal");
        byte[] frame = manifest.seal(master, signingKey);
        int[] order = positions(master, manifest.examId(), manifest.copyId());
        var result = new BufferedImage(SIZE, SIZE, BufferedImage.TYPE_INT_RGB);
        result.setRGB(0, 0, SIZE, SIZE, original.getRGB(0, 0, SIZE, SIZE, null, 0, SIZE), 0, SIZE);
        var samples = result.getRaster();
        for (int i = 0; i < order.length; i++) {
            int p = order[i], x = p / 3 % SIZE, y = p / (3 * SIZE), band = p % 3;
            int sample = samples.getSample(x, y, band);
            int bit = (frame[i / 8] >>> (7 - i % 8)) & 1;
            if ((sample & 1) != bit) {
                int step = sample == 0 || (sample != 255 && RANDOM.nextBoolean()) ? 1 : -1;
                samples.setSample(x, y, band, sample + step);
            }
        }
        return result;
    }

    public static Optional<SealManifest> extract(BufferedImage image, SecretKey master, PublicKey key,
                                                 UUID exam, UUID copy) throws GeneralSecurityException {
        if (!isRgb(image)) return Optional.empty();
        int[] order = positions(master, exam, copy);
        byte[] frame = new byte[SealManifest.FRAME];
        for (int i = 0; i < order.length; i++) {
            int p = order[i];
            int sample = image.getRaster().getSample(p / 3 % SIZE, p / (3 * SIZE), p % 3);
            frame[i / 8] |= (byte) ((sample & 1) << (7 - i % 8));
        }
        return SealManifest.open(frame, master, key, exam, copy);
    }

    private static boolean isRgb(BufferedImage image) {
        return image != null && image.getWidth() == SIZE && image.getHeight() == SIZE
                && image.getRaster().getNumBands() == 3 && image.getColorModel().getPixelSize() == 24
                && image.getColorModel().getColorSpace().isCS_sRGB();
    }

    public static byte[] encode(BufferedImage image) throws IOException {
        var bytes = new ByteArrayOutputStream();
        if (!isRgb(image) || !ImageIO.write(image, "PNG", bytes)) throw new IOException("Invalid RGB seal");
        return bytes.toByteArray();
    }

    public static Optional<BufferedImage> read(byte[] png) {
        if (png.length > 10 * 1024 * 1024) return Optional.empty();
        var reader = ImageIO.getImageReadersByFormatName("PNG").next();
        try (var input = new MemoryCacheImageInputStream(new ByteArrayInputStream(png))) {
            reader.setInput(input, true, true);
            if (reader.getWidth(0) != SIZE || reader.getHeight(0) != SIZE) return Optional.empty();
            return Optional.of(reader.read(0)).filter(PngSeal::isRgb);
        } catch (IOException | IllegalArgumentException invalid) {
            return Optional.empty();
        } finally {
            reader.dispose();
        }
    }
}
