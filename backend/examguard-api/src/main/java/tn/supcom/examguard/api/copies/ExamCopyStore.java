package tn.supcom.examguard.api.copies;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.examguard.crypto.Nonces;
import tn.supcom.examguard.marking.fingerprint.FingerprintCode;
import tn.supcom.examguard.marking.fingerprint.PdfFingerprint;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import tn.supcom.examguard.domain.TenantId;

/**
 * Stockage de demonstration, borne et limite a la vie du deploiement.
 *
 * <p><b>Cloisonnement par etablissement.</b> Les exemplaires sont indexes par
 * {@link CopyKey}, qui joint le locataire a l'identifiant. Toutes les operations
 * prennent un {@link TenantId} en <b>premier parametre</b>, et il n'existe aucune
 * variante sans lui -- c'est le compilateur, et non la discipline de relecture, qui
 * garantit qu'aucune requete ne traverse la frontiere entre deux etablissements.
 *
 * <p>Ce point n'est pas cosmetique. Avant le cloisonnement, {@code verify} ne recevait
 * aucune identite d'appelant, et {@code identify} parcourait <em>tout</em> le magasin :
 * un auditeur d'un etablissement pouvait soumettre un document et apprendre qu'il
 * s'agissait de l'exemplaire d'un autre etablissement. Pour une plateforme dont l'objet
 * meme est de tracer les fuites de sujets, c'etait la fuite.
 */
@ApplicationScoped
public class ExamCopyStore {
    private static final int MAX_COPIES = 4;

    /**
     * Etiquette de derivation de la cle de marquage par etablissement.
     *
     * <p>Fixee et versionnee : elle entre dans la derivation, donc la changer change
     * toutes les cles.
     */
    private static final byte[] MARKING_LABEL =
            "ExamGuard/marking/tenant/v1".getBytes(StandardCharsets.UTF_8);

    private final Map<CopyKey, StoredCopy> copies = new ConcurrentHashMap<>();
    private final KeyPair signingKey = newSigningKey();
    private final SecretKey masterMarkingKey = newMarkingKey();
    private final Map<TenantId, SecretKey> markingKeys = new ConcurrentHashMap<>();

    /**
     * Cle d'indexation : l'etablissement et l'identifiant de l'exemplaire.
     *
     * <p>Un {@code UUID} nu ne suffit pas comme cle. Non parce que deux etablissements
     * risqueraient de tirer le meme UUID -- c'est negligeable -- mais parce qu'un
     * {@code UUID} nu <em>se laisse chercher sans etablissement</em>. Avec cette cle, une
     * recherche qui ne nomme pas son locataire ne compile pas.
     */
    private record CopyKey(TenantId tenant, UUID copyId) {
    }

    public synchronized Optional<UUID> issue(TenantId tenant, String recipientId, byte[] pdf)
            throws GeneralSecurityException, PdfFingerprint.PdfNotMarkableException {
        if (copies.size() >= MAX_COPIES) {
            return Optional.empty();
        }

        String originalHash = HexFormat.of().formatHex(sha256(pdf));
        // La recherche d'un sujet source deja connu reste dans l'etablissement : deux
        // etablissements qui distribuent le meme PDF ne partagent pas pour autant leurs
        // exemplaires, ni les preuves qui vont avec.
        SourceExam exam = copies.entrySet().stream()
                .filter(entry -> entry.getKey().tenant().equals(tenant))
                .map(entry -> entry.getValue().exam())
                .filter(source -> source.hash().equals(originalHash)).findFirst().orElse(null);
        UUID examId = exam == null ? UUID.randomUUID() : exam.id();
        UUID copyId = UUID.randomUUID();
        long code = FingerprintCode.derive(markingKey(tenant), examId, copyId);
        byte[] marked = PdfFingerprint.embed(pdf, code);
        byte[] hash = sha256(marked);
        if (exam == null) {
            exam = new SourceExam(examId, originalHash, encrypt(examId, pdf));
        }

        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(signingKey.getPrivate());
        signature.update(proof(copyId, exam, hash));

        copies.put(new CopyKey(tenant, copyId),
                new StoredCopy(recipientId, exam, encrypt(copyId, marked), hash, signature.sign()));
        return Optional.of(copyId);
    }

    public Optional<byte[]> download(TenantId tenant, UUID copyId, String recipientId)
            throws GeneralSecurityException {
        StoredCopy copy = copies.get(new CopyKey(tenant, copyId));
        if (copy == null || !copy.recipientId().equals(recipientId)) {
            return Optional.empty();
        }
        return Optional.of(decrypt(copyId, copy.document()));
    }

    public Optional<Verdict> verify(TenantId tenant, UUID copyId, byte[] candidate)
            throws GeneralSecurityException {
        StoredCopy copy = copies.get(new CopyKey(tenant, copyId));
        if (copy == null) {
            return Optional.empty();
        }

        if (!verifyProof(copyId, copy)) {
            return Optional.of(Verdict.INDETERMINATE);
        }
        boolean matches = MessageDigest.isEqual(copy.hash(), sha256(candidate));
        return Optional.of(matches ? Verdict.VALID : Verdict.HASH_MISMATCH);
    }

    /**
     * Identifie un document parmi les exemplaires <b>de cet etablissement seulement</b>.
     *
     * <p>Le filtrage par locataire est fait en premier, avant toute comparaison
     * d'empreinte : rien de ce qui appartient a un autre etablissement n'est meme
     * examine. Sans lui, soumettre un document revenait a interroger l'ensemble de la
     * plateforme, et une reponse positive revelait a quel etablissement et a quel
     * exemplaire il appartenait.
     */
    public Optional<Identification> identify(TenantId tenant, byte[] candidate)
            throws GeneralSecurityException {
        Map<UUID, StoredCopy> registered = copies.entrySet().stream()
                .filter(entry -> entry.getKey().tenant().equals(tenant))
                .collect(java.util.stream.Collectors.toUnmodifiableMap(
                        entry -> entry.getKey().copyId(), Map.Entry::getValue));
        byte[] hash = sha256(candidate);
        List<UUID> exact = registered.entrySet().stream()
                .filter(entry -> MessageDigest.isEqual(entry.getValue().hash(), hash))
                .map(Map.Entry::getKey).toList();
        if (!exact.isEmpty()) {
            UUID copyId = exact.getFirst();
            return exact.size() == 1 && verifyProof(copyId, registered.get(copyId))
                    ? Optional.of(new Identification(copyId, Evidence.EXACT_MATCH)) : Optional.empty();
        }

        Map<SourceExam, List<UUID>> distributions = new HashMap<>();
        registered.forEach((id, copy) -> distributions.computeIfAbsent(copy.exam(), ignored -> new ArrayList<>())
                .add(id));
        UUID found = null;
        for (var exam : distributions.entrySet()) {
            SourceExam source = exam.getKey();
            byte[] original = decrypt(source.id(), source.original());
            Optional<PdfFingerprint.Detection> detection = PdfFingerprint.detect(original, candidate);
            if (detection.isEmpty()) {
                continue;
            }
            for (UUID copyId : exam.getValue()) {
                if (FingerprintCode.derive(markingKey(tenant), source.id(), copyId)
                        == detection.get().code()) {
                    if (found != null || !verifyProof(copyId, registered.get(copyId))) {
                        return Optional.empty();
                    }
                    found = copyId;
                }
            }
        }
        return found == null ? Optional.empty() : Optional.of(new Identification(found, Evidence.FINGERPRINT_HINT));
    }

    private boolean verifyProof(UUID copyId, StoredCopy copy) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(signingKey.getPublic());
        verifier.update(proof(copyId, copy.exam(), copy.hash()));
        return verifier.verify(copy.signature());
    }

    private static byte[] proof(UUID copyId, SourceExam exam, byte[] hash) {
        // Champs ASCII fixes, tries selon JCS. Aucun texte utilisateur dans la preuve.
        String canonical = "{\"copyId\":\"" + copyId + "\",\"domain\":\"EG/FILE/1\",\"examId\":\"" + exam.id()
                + "\",\"originalSha256\":\"" + exam.hash() + "\",\"sha256\":\"" + HexFormat.of().formatHex(hash) + "\"}";
        return canonical.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] sha256(byte[] document) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(document);
    }

    private static EncryptedPdf encrypt(UUID id, byte[] pdf) throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();
        byte[] nonce = Nonces.randomGcmNonce();
        byte[] ciphertext = gcm(Cipher.ENCRYPT_MODE, id, key, nonce).doFinal(pdf);
        return new EncryptedPdf(key, nonce, ciphertext);
    }

    private static byte[] decrypt(UUID id, EncryptedPdf pdf) throws GeneralSecurityException {
        return gcm(Cipher.DECRYPT_MODE, id, pdf.key(), pdf.nonce()).doFinal(pdf.ciphertext());
    }

    private static Cipher gcm(int mode, UUID copyId, SecretKey key, byte[] nonce) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(128, nonce));
        cipher.updateAAD(copyId.toString().getBytes(StandardCharsets.US_ASCII));
        return cipher;
    }

    private static KeyPair newSigningKey() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 indisponible", e);
        }
    }

    /**
     * Cle de marquage propre a un etablissement, derivee de la cle maitresse par
     * HKDF-SHA256.
     *
     * <p>Defense en profondeur : meme si un code d'empreinte fuitait, il ne vaut rien
     * dans un autre etablissement, puisque la cle qui l'a produit n'y est pas la meme.
     * La derivation passe par la meme primitive que {@code FingerprintCode}, dont la
     * signature reste inchangee -- ses vecteurs d'essai, recalcules independamment en
     * Python, restent donc valables tels quels.
     *
     * <p>Mise en cache par etablissement : la derivation est deterministe, donc la
     * recalculer a chaque exemplaire serait du travail pur.
     */
    private SecretKey markingKey(TenantId tenant) {
        return markingKeys.computeIfAbsent(tenant, scope -> {
            try {
                var parameters = HKDFParameterSpec.ofExtract()
                        .addIKM(masterMarkingKey)
                        .addSalt(MARKING_LABEL)
                        .thenExpand(scope.value().getBytes(StandardCharsets.UTF_8), 32);
                byte[] derived = KDF.getInstance("HKDF-SHA256")
                        .deriveData(parameters);
                return new SecretKeySpec(derived, "HmacSHA256");
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("HKDF-SHA256 indisponible", e);
            }
        });
    }

    private static SecretKey newMarkingKey() {
        try {
            KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
            generator.init(256);
            return generator.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 indisponible", e);
        }
    }

    public enum Verdict {
        VALID, HASH_MISMATCH, INDETERMINATE
    }

    public enum Evidence {
        EXACT_MATCH, FINGERPRINT_HINT
    }

    public record Identification(UUID copyId, Evidence evidence) {
    }

    private record EncryptedPdf(SecretKey key, byte[] nonce, byte[] ciphertext) {
    }

    private record SourceExam(UUID id, String hash, EncryptedPdf original) {
    }

    private record StoredCopy(String recipientId, SourceExam exam, EncryptedPdf document, byte[] hash, byte[] signature) {
    }
}
