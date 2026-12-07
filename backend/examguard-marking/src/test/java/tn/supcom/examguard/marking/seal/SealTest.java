package tn.supcom.examguard.marking.seal;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.awt.image.BufferedImage;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class SealTest {
    static final UUID EXAM = new UUID(0, 1);
    static final UUID COPY = new UUID(0, 2);
    static final SecretKey MASTER = key();

    private static SecretKey key() {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) key[i] = (byte) i;
        return new SecretKeySpec(key, "HmacSHA256");
    }

    static SealManifest example(UUID copy) {
        return new SealManifest(EXAM, copy, 0xfedcba987654L, 1800000123, "af".repeat(32));
    }

    @Test
    void independentHkdfAndChaCha20Vectors() throws Exception {
        // Python hmac.digest + cryptography ChaCha20, counter 1 and twelve zero bytes.
        assertEquals("1ae82436f5110fe39d64cdb6c2ec2cf918e4cf65ec9e69bd24b909f23c23cf26",
                HexFormat.of().formatHex(SealManifest.derive(MASTER, true, EXAM, COPY).getEncoded()));
        assertEquals("a3ba31b2922307a450426814380b2ff9409e27e3185644fbd8d5253c4f529471",
                HexFormat.of().formatHex(SealManifest.derive(MASTER, false, EXAM, COPY).getEncoded()));
        int[] order = PngSeal.positions(MASTER, EXAM, COPY);
        assertArrayEquals(new int[]{64630, 74289, 54474, 109434, 100085, 128817, 49747, 110547,
                63261, 131472, 29479, 147475, 172524, 100189, 102702, 1958}, Arrays.copyOf(order, 16));
        assertEquals(1384, Arrays.stream(order).distinct().count());
        assertTrue(Arrays.stream(order).allMatch(p -> p >= 0 && p < PngSeal.CHANNELS));
    }

    @Test
    void verifiesFrameAndRejectsInvalidLengthContextKeySignatureAndTag() throws Exception {
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var keys = generator.generateKeyPair();
        var manifest = example(COPY);
        var frame = manifest.seal(MASTER, keys.getPrivate());
        assertEquals(173, frame.length);
        assertEquals(manifest, SealManifest.open(frame, MASTER, keys.getPublic(), EXAM, COPY).orElseThrow());
        assertTrue(SealManifest.open(frame, MASTER, generator.generateKeyPair().getPublic(), EXAM, COPY).isEmpty());
        assertTrue(SealManifest.open(frame, MASTER, keys.getPublic(), EXAM, UUID.randomUUID()).isEmpty());
        assertTrue(SealManifest.open(frame, MASTER, keys.getPublic(), UUID.randomUUID(), COPY).isEmpty());
        assertTrue(SealManifest.open(Arrays.copyOf(frame, 172), MASTER, keys.getPublic(), EXAM, COPY).isEmpty());
        for (int i = 0; i < frame.length; i++) {
            frame[i] ^= 1;
            assertTrue(SealManifest.open(frame, MASTER, keys.getPublic(), EXAM, COPY).isEmpty());
            frame[i] ^= 1;
        }
    }

    @Test
    void pngRoundTripAcrossTenRecipientsAndIndependentChangedComponents() throws Exception {
        var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var original = SealArtwork.create(new Random(21));
        var maps = new HashSet<java.util.BitSet>();
        var positions = new HashSet<String>();
        var encryption = new HashSet<String>();
        for (int n = 0; n < 10; n++) {
            var id = new UUID(42, n);
            var m = example(id);
            var marked = PngSeal.embed(original, m, MASTER, keys.getPrivate());
            var read = PngSeal.read(PngSeal.encode(marked)).orElseThrow();
            assertEquals(m, PngSeal.extract(read, MASTER, keys.getPublic(), EXAM, id).orElseThrow());
            assertTrue(PngSeal.extract(read, MASTER, keys.getPublic(), EXAM, COPY).isEmpty());
            var changes = new java.util.BitSet();
            for (int p = 0; p < PngSeal.CHANNELS; p++) {
                int x = p / 3 % 256, y = p / 768, band = p % 3;
                int delta = original.getRaster().getSample(x, y, band) - read.getRaster().getSample(x, y, band);
                if (delta != 0) {
                    assertEquals(1, Math.abs(delta));
                    changes.set(p);
                }
            }
            assertTrue(changes.cardinality() > 0 && changes.cardinality() <= 1384);
            assertTrue(maps.add(changes));
            assertTrue(positions.add(Arrays.toString(PngSeal.positions(MASTER, EXAM, id))));
            assertTrue(encryption.add(HexFormat.of().formatHex(SealManifest.derive(MASTER, false, EXAM, id).getEncoded())));
        }
    }

    @Test
    void handlesBoundaryValuesAndRejectsInvalidInputs() throws Exception {
        var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var image = new BufferedImage(256, 256, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < 256; y++) for (int x = 0; x < 256; x++) image.setRGB(x, y, 0xff00ff);
        var marked = PngSeal.embed(image, example(COPY), MASTER, keys.getPrivate());
        for (int y = 0; y < 256; y++) {
            for (int x = 0; x < 256; x++) {
                assertTrue(marked.getRaster().getSample(x, y, 0) >= 254);
                assertTrue(marked.getRaster().getSample(x, y, 1) <= 1);
                assertTrue(marked.getRaster().getSample(x, y, 2) >= 254);
            }
        }
        assertTrue(PngSeal.read(new byte[]{1, 2}).isEmpty());
        assertTrue(PdfSeal.extract(new byte[]{1, 2}).isEmpty());
        assertTrue(PngSeal.extract(image, MASTER, keys.getPublic(), EXAM, COPY).isEmpty());
        assertTrue(PngSeal.extract(new BufferedImage(1, 1, BufferedImage.TYPE_INT_RGB),
                MASTER, keys.getPublic(), EXAM, COPY).isEmpty());
    }
}
