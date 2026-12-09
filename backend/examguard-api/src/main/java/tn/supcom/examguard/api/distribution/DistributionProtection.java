package tn.supcom.examguard.api.distribution;

import jakarta.json.Json;
import tn.supcom.examguard.crypto.Nonces;
import tn.supcom.examguard.domain.TenantId;
import tn.supcom.examguard.marking.fingerprint.FingerprintCode;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;
import tn.supcom.examguard.marking.watermark.PdfWatermark;
import tn.supcom.examguard.marking.seal.PdfSeal;
import tn.supcom.examguard.marking.seal.PngSeal;
import tn.supcom.examguard.marking.seal.SealArtwork;
import tn.supcom.examguard.marking.seal.SealManifest;

import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Encrypted document files and stable, versioned keys for a durable distribution. */
final class DistributionProtection {
    private static final int KEY_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final int MAX_FILE_BYTES = PdfFingerprint.MAX_PDF_BYTES + NONCE_BYTES + TAG_BYTES;
    private static final String DOCUMENT_KEY = "examguard-pdf-v";
    private static final String PROOF_KEY = "examguard-proof-v";

    private static final String MANIFEST_KEY = "examguard-manifest-v";

    private final Path directory;
    private final Map<Integer, Keys> versions;
    private final int currentVersion;

    DistributionProtection(Path directory, Path keyStore, char[] password, int currentVersion)
            throws IOException, GeneralSecurityException {
        if (currentVersion < 1 || !directory.isAbsolute() || !keyStore.isAbsolute()) {
            throw new IllegalArgumentException("Distribution paths must be absolute and the key version positive");
        }
        this.directory = Files.createDirectories(directory).toRealPath();
        this.currentVersion = currentVersion;
        this.versions = loadKeys(keyStore, password);
        keys(currentVersion);
    }

    int currentVersion() {
        return currentVersion;
    }

    void write(TenantId tenant, UUID id, byte[] pdf) throws IOException, GeneralSecurityException {
        if (pdf.length == 0 || pdf.length > PdfFingerprint.MAX_PDF_BYTES) {
            throw new IOException("Invalid plaintext document size");
        }
        byte[] nonce = Nonces.randomGcmNonce();
        byte[] encrypted = cipher(Cipher.ENCRYPT_MODE, tenant, id, currentVersion, nonce).doFinal(pdf);
        ByteBuffer buffer = ByteBuffer.allocate(nonce.length + encrypted.length).put(nonce).put(encrypted).flip();
        Path target = path(id);

        // The transaction publishes the database reference only after the full file is flushed.
        // CREATE_NEW protects an existing document even if a storage identifier is reused.
        FileChannel channel = FileChannel.open(target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        try (channel) {
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
            channel.force(true);
        } catch (IOException failure) {
            try {
                Files.deleteIfExists(target);
            } catch (IOException cleanupFailure) {
                failure.addSuppressed(cleanupFailure);
            }
            throw failure;
        }
    }

    byte[] read(TenantId tenant, UUID id, int version) throws IOException, GeneralSecurityException {
        byte[] file;
        try (var input = Files.newInputStream(path(id), LinkOption.NOFOLLOW_LINKS)) {
            file = input.readNBytes(MAX_FILE_BYTES + 1);
        }
        if (file.length <= NONCE_BYTES + TAG_BYTES || file.length > MAX_FILE_BYTES) {
            throw new IOException("Invalid encrypted document size");
        }
        byte[] nonce = Arrays.copyOf(file, NONCE_BYTES);
        return cipher(Cipher.DECRYPT_MODE, tenant, id, version, nonce)
                .doFinal(file, NONCE_BYTES, file.length - NONCE_BYTES);
    }

    void discard(UUID id) throws IOException {
        Files.deleteIfExists(path(id));
    }

    CopyMarker prepareMarking(TenantId tenant, UUID sessionId, UUID versionId, byte[] source, String sourceSha256)
            throws GeneralSecurityException, IOException {
        if (!sourceSha256.equals(sha256(source))) {
            throw new GeneralSecurityException("Original PDF integrity check failed");
        }
        KeyPair signing = keys(currentVersion).manifest();
        if (signing == null) {
            throw new DistributionException(503, "SEAL_UNAVAILABLE", "Service de scellement indisponible.");
        }
        SecretKey key = markingKey(tenant, currentVersion);
        PdfWatermark.Prepared watermark = PdfWatermark.prepare(key, sessionId);
        return (copyId, issuedAt) -> {
            long code = FingerprintCode.derive(key, versionId, copyId);
            byte[] personalized = PdfFingerprint.embed(source, code);
            var manifest = new SealManifest(sessionId, copyId, code >>> 16, issuedAt.getEpochSecond(), sourceSha256);
            var seal = PngSeal.embed(SealArtwork.create(), manifest, key, signing.getPrivate());
            byte[] marked = watermark.embed(personalized, PngSeal.encode(seal));
            var recovered = PdfSeal.extract(marked).orElseThrow(() -> new IOException("Missing serialized seal"));
            if (PngSeal.extract(recovered, key, signing.getPublic(), sessionId, copyId).filter(manifest::equals).isEmpty()) {
                throw new IOException("Serialized seal verification failed");
            }
            if (PdfFingerprint.detect(source, marked).filter(d -> d.code() == code).isEmpty()) {
                throw new IOException("Watermark did not preserve the recipient fingerprint");
            }
            return marked;
        };
    }

    Optional<SealManifest> manifest(TenantId tenant, DistributionRepository.Copy copy, BufferedImage seal)
            throws GeneralSecurityException {
        KeyPair pair = keys(copy.keyVersion()).manifest();
        if (pair == null) return Optional.empty();
        return PngSeal.extract(seal, markingKey(tenant, copy.keyVersion()), pair.getPublic(), copy.sessionId(), copy.id());
    }

    long fingerprint(TenantId tenant, UUID versionId, UUID copyId, int version) throws GeneralSecurityException {
        return FingerprintCode.derive(markingKey(tenant, version), versionId, copyId);
    }

    SecretKey markingKey(TenantId tenant, int version) throws GeneralSecurityException {
        return derive(keys(version).master(), "ExamGuard/marking/tenant/v1:" + tenant, "HmacSHA256");
    }

    String auditActor(TenantId tenant, String actor) throws GeneralSecurityException {
        SecretKey key = derive(keys(currentVersion).master(), "ExamGuard/audit/actor/v1:" + tenant, "HmacSHA256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return "v" + currentVersion + ":" + HexFormat.of().formatHex(mac.doFinal(utf8(actor)));
    }

    byte[] signCopy(TenantId tenant, UUID versionId, UUID copyId, String recipient, String originalHash,
                    String copyHash) throws GeneralSecurityException {
        return sign(copyProof(tenant, versionId, copyId, recipient, originalHash, copyHash, currentVersion));
    }

    boolean verifyCopy(TenantId tenant, UUID versionId, UUID copyId, String recipient, String originalHash,
                       String copyHash, int version, byte[] signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(keys(version).publicKey());
        verifier.update(copyProof(tenant, versionId, copyId, recipient, originalHash, copyHash, version));
        return verifier.verify(signature);
    }

    byte[] signReceipt(TenantId tenant, UUID receiptId, UUID copyId, String recipient, Instant downloadedAt,
                       String copyHash) throws GeneralSecurityException {
        return sign(utf8(Json.createObjectBuilder()
                .add("copyId", copyId.toString())
                .add("domain", "EG/RECU/1")
                .add("downloadedAt", downloadedAt.toString())
                .add("keyVersion", currentVersion)
                .add("receiptId", receiptId.toString())
                .add("recipientId", recipient)
                .add("sha256", copyHash)
                .add("tenant", tenant.value())
                .build().toString()));
    }

    static String sha256(byte[] document) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(document));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private Path path(UUID id) {
        return directory.resolve(id + ".pdf.gcm");
    }

    private Cipher cipher(int mode, TenantId tenant, UUID id, int version, byte[] nonce)
            throws GeneralSecurityException {
        String context = "ExamGuard/document/v1:" + tenant + ':' + id + ':' + version;
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, derive(keys(version).master(), context, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(utf8(context));
        return cipher;
    }

    private byte[] sign(byte[] payload) throws GeneralSecurityException {
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(keys(currentVersion).privateKey());
        signature.update(payload);
        return signature.sign();
    }

    private static byte[] copyProof(TenantId tenant, UUID versionId, UUID copyId, String recipient,
                                    String originalHash, String sha256, int version) {
        return utf8(Json.createObjectBuilder()
                .add("copyId", copyId.toString())
                .add("domain", "EG/FILE/1")
                .add("examId", versionId.toString())
                .add("keyVersion", version)
                .add("originalSha256", originalHash)
                .add("recipientId", recipient)
                .add("sha256", sha256)
                .add("tenant", tenant.value())
                .build().toString());
    }

    private static SecretKey derive(SecretKey master, String info, String algorithm)
            throws GeneralSecurityException {
        var parameters = HKDFParameterSpec.ofExtract().addIKM(master).thenExpand(utf8(info), KEY_BYTES);
        byte[] material = KDF.getInstance("HKDF-SHA256").deriveData(parameters);
        try {
            return new SecretKeySpec(material, algorithm);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    private Keys keys(int version) throws GeneralSecurityException {
        Keys result = versions.get(version);
        if (result == null) {
            throw new GeneralSecurityException("Distribution key version unavailable");
        }
        return result;
    }

    private static Map<Integer, Keys> loadKeys(Path file, char[] password) throws IOException, GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            store.load(input, password);
        }
        Map<Integer, Keys> loaded = new HashMap<>();
        var aliases = store.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (!alias.startsWith(DOCUMENT_KEY)) {
                continue;
            }
            int version = Integer.parseInt(alias.substring(DOCUMENT_KEY.length()));
            var certificate = store.getCertificate(PROOF_KEY + version);
            if (version < 1 || !alias.equals(DOCUMENT_KEY + version)
                    || !(store.getKey(alias, password) instanceof SecretKey master)
                    || !(store.getKey(PROOF_KEY + version, password) instanceof PrivateKey privateKey)
                    || certificate == null) {
                throw new GeneralSecurityException("Incomplete distribution keys");
            }
            PublicKey publicKey = certificate.getPublicKey();
            checkKeys(master, privateKey, publicKey);
            KeyPair manifest = null;
            String name = MANIFEST_KEY + version;
            if (store.containsAlias(name)) {
                if (!(store.getKey(name, password) instanceof PrivateKey signing) || store.getCertificate(name) == null) {
                    throw new GeneralSecurityException("Incomplete manifest key");
                }
                var verification = store.getCertificate(name).getPublicKey();
                checkKeys(master, signing, verification);
                manifest = new KeyPair(verification, signing);
            }
            loaded.put(version, new Keys(master, privateKey, publicKey, manifest));
        }
        for (Keys keys : loaded.values()) {
            if (keys.manifest() != null && loaded.values().stream()
                    .anyMatch(other -> other.publicKey().equals(keys.manifest().getPublic()))) {
                throw new GeneralSecurityException("Manifest and proof signing keys must be independent");
            }
        }
        return Map.copyOf(loaded);
    }

    private static void checkKeys(SecretKey master, PrivateKey privateKey, PublicKey publicKey)
            throws GeneralSecurityException {
        byte[] material = master.getEncoded();
        try {
            if (!"AES".equals(master.getAlgorithm()) || material == null || material.length != KEY_BYTES) {
                throw new GeneralSecurityException("Expected an AES-256 master key");
            }
        } finally {
            if (material != null) {
                Arrays.fill(material, (byte) 0);
            }
        }
        Signature signature = Signature.getInstance("Ed25519");
        byte[] check = utf8("ExamGuard/distribution/key-check/v1");
        signature.initSign(privateKey);
        signature.update(check);
        byte[] signed = signature.sign();
        signature.initVerify(publicKey);
        signature.update(check);
        if (!signature.verify(signed)) {
            throw new GeneralSecurityException("Distribution proof key does not match its certificate");
        }
    }

    private static byte[] utf8(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    @FunctionalInterface
    interface CopyMarker {
        byte[] mark(UUID copyId, Instant issuedAt) throws GeneralSecurityException, IOException;
    }

    private record Keys(SecretKey master, PrivateKey privateKey, PublicKey publicKey, KeyPair manifest) {
    }
}
