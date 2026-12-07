package tn.supcom.examguard.marking.seal;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.junit.jupiter.api.Test;
import tn.supcom.examguard.marking.watermark.PdfWatermark;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static tn.supcom.examguard.marking.seal.SealTest.*;

@EnabledIfSystemProperty(named = "examguard.seal.evaluate", matches = "true")
class SealEvaluationTest {
    private static final int N = 200;
    private static final int CALIBRATION = 100;
    private static final String[] DETECTORS = {"parity", "pairs", "roughness"};
    // Separate seeds from the v1 benchmark and the development comparison.
    private static final long CALIBRATION_SEED = 720_000L;
    private static final long TEST_SEED = 840_000L;

    @Test
    void benchmark() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        double[][] calibration = new double[DETECTORS.length][CALIBRATION];
        double[][] blank = new double[DETECTORS.length][N], marked = new double[DETECTORS.length][N];
        var csv = new StringBuilder("sample,psnr_db,changed,valid,mutated_rejected,blank_parity,marked_parity,blank_pairs,marked_pairs,blank_roughness,marked_roughness\n");
        for (int i = 0; i < CALIBRATION; i++) {
            scores(SealArtwork.create(new Random(CALIBRATION_SEED + i)), calibration, i);
        }
        double min = Double.POSITIVE_INFINITY;
        int maxChanges = 0;
        for (int i = 0; i < N; i++) {
            var id = new UUID(TEST_SEED, i);
            var m = example(id);
            var cover = SealArtwork.create(new Random(TEST_SEED + i));
            var stego = PngSeal.embed(cover, m, MASTER, pair.getPrivate());
            var read = PngSeal.read(PngSeal.encode(stego)).orElseThrow();
            assertEquals(m, PngSeal.extract(read, MASTER, pair.getPublic(), EXAM, id).orElseThrow());
            assertTrue(PngSeal.extract(cover, MASTER, pair.getPublic(), EXAM, id).isEmpty());
            int changed = 0;
            for (int y = 0; y < 256; y++) {
                for (int x = 0; x < 256; x++) {
                    for (int b = 0; b < 3; b++) {
                        int delta = cover.getRaster().getSample(x, y, b) - read.getRaster().getSample(x, y, b);
                        if (delta != 0) {
                            assertEquals(1, Math.abs(delta));
                            changed++;
                        }
                    }
                }
            }
            maxChanges = Math.max(maxChanges, changed);
            double psnr = 10 * Math.log10(255.0 * 255 * PngSeal.CHANNELS / changed);
            min = Math.min(min, psnr);
            scores(cover, blank, i);
            scores(read, marked, i);
            int p = PngSeal.positions(MASTER, EXAM, id)[(i * 37) % 1384];
            int x = p / 3 % 256, y = p / 768, band = p % 3;
            read.getRaster().setSample(x, y, band, read.getRaster().getSample(x, y, band) ^ 1);
            assertTrue(PngSeal.extract(read, MASTER, pair.getPublic(), EXAM, id).isEmpty());
            csv.append(String.format(Locale.ROOT, "%d,%.5f,%d,1,1,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f%n",
                    i, psnr, changed, blank[0][i], marked[0][i], blank[1][i], marked[1][i],
                    blank[2][i], marked[2][i]));
        }
        System.out.printf(Locale.ROOT, "Seal: %d/%d valid, %d mutations rejected, PSNR min %.3f dB, max changes %d%n",
                N, N, N, min, maxChanges);
        assertTrue(min >= 60);
        assertTrue(maxChanges < PngSeal.CHANNELS * 0.02);
        Files.createDirectories(Path.of("target"));
        Files.writeString(Path.of("target/seal-bench.csv"), csv);
        for (int j = 0; j < DETECTORS.length; j++) {
            Arrays.sort(calibration[j]);
            double threshold = calibration[j][94];
            long fp = Arrays.stream(blank[j]).filter(v -> v > threshold).count();
            long tp = Arrays.stream(marked[j]).filter(v -> v > threshold).count();
            int[] indices = new int[N];
            for (int k = 0; k < N; k++) indices[k] = k;
            double auc = auc(blank[j], marked[j], indices);
            // Each pair shares its base image. Resample the pairs together.
            Random random = new Random(327);
            double[] bootstrap = new double[1000];
            for (int k = 0; k < bootstrap.length; k++) {
                for (int n = 0; n < N; n++) indices[n] = random.nextInt(N);
                bootstrap[k] = auc(blank[j], marked[j], indices);
            }
            Arrays.sort(bootstrap);
            System.out.printf(Locale.ROOT, "Seal %s AUC=%.5f CI95=[%.5f,%.5f] FP=%d/%d TP=%d/%d%n",
                    DETECTORS[j], auc, bootstrap[24], bootstrap[974], fp, N, tp, N);
        }
    }

    private static void scores(BufferedImage image, double[][] result, int i) {
        int[] histogram = new int[256];
        for (int y = 0; y < 256; y++) {
            for (int x = 0; x < 256; x++) {
                for (int band = 0; band < 3; band++) histogram[image.getRaster().getSample(x, y, band)]++;
            }
        }
        int parity = 0;
        double pairs = 0;
        for (int v = 0; v < 256; v += 2) {
            int d = histogram[v] - histogram[v + 1];
            parity += d;
            pairs += (double) d * d / Math.max(1, histogram[v] + histogram[v + 1]);
        }
        int roughness = 0;
        for (int v = 1; v < 255; v++) {
            roughness += Math.abs(histogram[v - 1] - 2 * histogram[v] + histogram[v + 1]);
        }
        result[2][i] = -roughness;
        result[0][i] = -Math.abs(parity);
        result[1][i] = -pairs;
    }

    private static double auc(double[] blank, double[] marked, int[] indices) {
        double wins = 0;
        for (int a : indices) {
            for (int b : indices) {
                if (marked[a] > blank[b]) wins++;
                else if (marked[a] == blank[b]) wins += 0.5;
            }
        }
        return wins / (N * N);
    }

    @Test
    void rereadOneHundredSerializedPdfSeals() throws Exception {
        byte[] source;
        try (var doc = new PDDocument(); var output = new java.io.ByteArrayOutputStream()) {
            doc.addPage(new PDPage());
            doc.addPage(new PDPage());
            doc.save(output);
            source = output.toByteArray();
        }
        var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        for (int i = 0; i < 100; i++) {
            var id = new UUID(65, i);
            var manifest = example(id);
            var image = PngSeal.embed(SealArtwork.create(), manifest, MASTER, keys.getPrivate());
            byte[] pdf = PdfWatermark.embed(source, MASTER, EXAM, PngSeal.encode(image));
            var read = PdfSeal.extract(pdf).orElseThrow();
            assertEquals(manifest, PngSeal.extract(read, MASTER, keys.getPublic(), EXAM, id).orElseThrow());
        }
        System.out.println("Seal PDF verification: 100/100");
    }

    @Test
    void tenThousandEncryptionsUnderOneTestKey() throws Exception {
        var signing = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPrivate();
        var nonces = new HashSet<String>();
        var manifest = example(COPY);
        for (int i = 0; i < 10_000; i++) {
            byte[] frame = manifest.seal(MASTER, signing);
            assertTrue(nonces.add(HexFormat.of().formatHex(frame, 2, 14)));
        }
        System.out.println("Seal nonces distinct: " + nonces.size());
    }
}
