package tn.supcom.examguard.iam.tool;

import tn.supcom.examguard.crypto.Argon2idHasher;
import tn.supcom.examguard.crypto.ClientPasswordHash;
import tn.supcom.examguard.crypto.Ed25519Keys;
import tn.supcom.examguard.crypto.PasetoV4Public;
import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;

import java.io.Console;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Arrays;

/**
 * Outil d'administration : produit une ligne d'annuaire, ou une cle de signature.
 *
 * <pre>
 *   # une entree d'annuaire pour examguard-users.properties
 *   java -cp iam-1.0.jar:... tn.supcom.examguard.iam.tool.HashPassword alice ENSEIGNANT
 *
 *   # une cle de signature a ranger dans examguard.iam.signing-key
 *   java -cp iam-1.0.jar:... tn.supcom.examguard.iam.tool.HashPassword --signing-key
 * </pre>
 *
 * <p>Le mot de passe est lu sur la console sans echo, jamais pris en argument : un
 * argument de ligne de commande est visible de tout utilisateur de la machine dans la
 * table des processus, et reste dans l'historique de l'interpreteur.
 *
 * <p>L'outil applique lui-meme le pre-hachage SHA3-224 du client, de sorte que
 * l'empreinte produite corresponde exactement a ce que le serveur verifiera.
 */
public final class HashPassword {

    private HashPassword() {
        throw new AssertionError("outil, non instanciable");
    }

    public static void main(String[] args) throws GeneralSecurityException {
        if (args.length == 1 && "--signing-key".equals(args[0])) {
            printSigningKey();
            return;
        }
        if (args.length != 3) {
            System.err.println("usage : HashPassword <locataire> <identifiant> <ROLE>");
            System.err.println("        HashPassword --signing-key");
            System.err.println();
            System.err.println("  locataire : etablissement, 2 a 32 caracteres [a-z0-9-]");
            System.err.println("  ROLE      : " + String.join(", ", Roles.all()));
            System.exit(2);
            return;
        }

        // Valide avant de demander le mot de passe : il serait desagreable de le taper
        // deux fois pour apprendre ensuite que le role est mal orthographie.
        TenantId tenant;
        try {
            tenant = TenantId.of(args[0]);
        } catch (IllegalArgumentException e) {
            System.err.println("locataire invalide : " + e.getMessage());
            System.exit(2);
            return;
        }
        String role = args[2].toUpperCase(java.util.Locale.ROOT);
        if (!Roles.isKnown(role)) {
            System.err.println("role inconnu : " + args[2]);
            System.err.println("roles connus : " + String.join(", ", Roles.all()));
            System.exit(2);
            return;
        }

        Console console = System.console();
        if (console == null) {
            System.err.println("console indisponible : lancer cet outil dans un terminal");
            System.exit(2);
            return;
        }
        char[] password = console.readPassword("Mot de passe pour %s/%s : ", tenant, args[1]);
        char[] again = console.readPassword("Confirmer : ");
        try {
            if (!Arrays.equals(password, again)) {
                System.err.println("les deux saisies different");
                System.exit(1);
                return;
            }
            byte[] secret = ClientPasswordHash.decode(ClientPasswordHash.of(password));
            try {
                System.out.println();
                System.out.println("# ligne a ajouter au fichier examguard.iam.users");
                System.out.println(tenant + "/" + args[1].toLowerCase(java.util.Locale.ROOT)
                        + " = " + role
                        + " : " + Argon2idHasher.hash(secret));
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(again, '\0');
        }
    }

    private static void printSigningKey() throws GeneralSecurityException {
        KeyPair pair = PasetoV4Public.generateKeyPair();
        System.out.println("# IAM : -Dexamguard.iam.signing-key=...");
        System.out.println(Ed25519Keys.encodePrivateKey(pair.getPrivate()));
        System.out.println();
        System.out.println("# API : -Dexamguard.iam.public-key=...");
        System.out.println(PasetoV4Public.encodePublicKey(pair.getPublic()));
    }
}
