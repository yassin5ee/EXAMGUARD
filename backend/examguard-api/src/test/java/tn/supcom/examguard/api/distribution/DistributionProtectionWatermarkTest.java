package tn.supcom.examguard.api.distribution;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;
import tn.supcom.examguard.marking.watermark.PdfWatermark;
import tn.supcom.examguard.marking.watermark.WatermarkCode;

import java.io.ByteArrayOutputStream;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class DistributionProtectionWatermarkTest {
    @TempDir
    Path workDir;

    @Test
    void issuedCopiesShareSessionWatermarkAndKeepTheirOwnFingerprint() throws Exception {
        Path keystore = workDir.resolve("distribution.p12");
        String password = UUID.randomUUID().toString();
        createKey(keystore, password, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", "examguard-pdf-v1");
        createKey(keystore, password, "-genkeypair", "-keyalg", "Ed25519", "-dname", "CN=ExamGuard Test",
                "-alias", "examguard-proof-v1");

        var tenant = TenantId.of("supcom");
        var session = UUID.randomUUID();
        var version = UUID.randomUUID();
        byte[] source = sample();
        String sourceSha256 = DistributionProtection.sha256(source);
        var legacy = new DistributionProtection(workDir.resolve("documents"), keystore, password.toCharArray(), 1);
        var unavailable = assertThrows(DistributionException.class,
                () -> legacy.prepareMarking(tenant, session, version, source, sourceSha256));
        assertEquals(503, unavailable.status());
        assertEquals("SEAL_UNAVAILABLE", unavailable.code());

        createKey(keystore, password, "-genkeypair", "-keyalg", "Ed25519", "-dname", "CN=Manifest Test",
                "-alias", "examguard-manifest-v1");
        var protection = new DistributionProtection(workDir.resolve("documents"), keystore, password.toCharArray(), 1);
        var copy1 = UUID.randomUUID();
        var copy2 = UUID.randomUUID();
        assertThrows(GeneralSecurityException.class,
                () -> protection.prepareMarking(tenant, session, version, source, "0".repeat(64)));
        var marker = protection.prepareMarking(tenant, session, version, source, sourceSha256);
        byte[] a = marker.mark(copy1, Instant.now());
        byte[] b = marker.mark(copy2, Instant.now());
        var key = protection.markingKey(tenant, 1);
        assertEquals(WatermarkCode.derive(key, session), PdfWatermark.detect(a, key).orElseThrow().code());
        assertEquals(PdfWatermark.detect(a, key).orElseThrow().code(), PdfWatermark.detect(b, key).orElseThrow().code());
        assertEquals(protection.fingerprint(tenant, version, copy1, 1), PdfFingerprint.detect(source, a).orElseThrow().code());
        assertEquals(protection.fingerprint(tenant, version, copy2, 1), PdfFingerprint.detect(source, b).orElseThrow().code());
        assertNotEquals(DistributionProtection.sha256(a), DistributionProtection.sha256(b));
        long expected = WatermarkCode.derive(key, session);
        assertFalse(PdfWatermark.detect(a, protection.markingKey(TenantId.of("other"), 1))
                .filter(d -> d.code() == expected).isPresent());

        // Watermark and proof survive a restart with the persisted key version.
        String hash = DistributionProtection.sha256(a);
        byte[] signature = protection.signCopy(tenant, version, copy1, "amal", sourceSha256, hash);
        protection.write(tenant, copy1, a);
        var restarted = new DistributionProtection(workDir.resolve("documents"), keystore, password.toCharArray(), 1);
        byte[] recovered = restarted.read(tenant, copy1, 1);
        assertArrayEquals(a, recovered);
        assertTrue(restarted.verifyCopy(tenant, version, copy1, "amal", sourceSha256, hash, 1, signature));
        assertEquals(WatermarkCode.derive(key, session),
                PdfWatermark.detect(recovered, restarted.markingKey(tenant, 1)).orElseThrow().code());
    }

    private static void createKey(Path file, String password, String... args) throws Exception {
        String exe = System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool";
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", exe).toString()));
        command.addAll(List.of(args));
        command.addAll(List.of("-storetype", "PKCS12", "-keystore", file.toString(),
                "-storepass:env", "EXAMGUARD_TEST_KEY_PASSWORD", "-keypass:env", "EXAMGUARD_TEST_KEY_PASSWORD", "-noprompt"));
        var builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT);
        builder.environment().put("EXAMGUARD_TEST_KEY_PASSWORD", password);
        var process = builder.start();
        process.getOutputStream().close();
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail("keytool timeout");
        }
        assertEquals(0, process.exitValue());
    }

    private static byte[] sample() throws Exception {
        try (var pdf = new PDDocument(); var bytes = new ByteArrayOutputStream()) {
            var font = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
            for (int page = 0; page < 4; page++) {
                var sheet = new PDPage();
                pdf.addPage(sheet);
                try (var content = new PDPageContentStream(pdf, sheet)) {
                    content.beginText();
                    content.setFont(font, 11);
                    content.setLeading(18);
                    content.newLineAtOffset(45, 700);
                    for (int line = 0; line < 8; line++) {
                        content.showText("Question " + (page * 8 + line + 1)
                                + " all answers should explain your reasoning in clear steps for this written exam.");
                        content.newLine();
                    }
                    content.endText();
                }
            }
            pdf.save(bytes);
            return bytes.toByteArray();
        }
    }
}
