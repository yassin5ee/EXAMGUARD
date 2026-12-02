package tn.supcom.examguard.iam.auth;

import tn.supcom.examguard.domain.Roles;
import tn.supcom.examguard.domain.TenantId;

/**
 * Un compte, tel que l'annuaire le rend.
 *
 * @param tenant       etablissement auquel ce compte appartient. Un meme identifiant
 *                     peut exister dans deux etablissements sans etre le meme compte.
 * @param username     identifiant de connexion
 * @param passwordHash empreinte Argon2id au format PHC. Jamais un mot de passe, jamais
 *                     l'empreinte SHA3-224 recue du client : l'empreinte de l'empreinte.
 * @param role         l'unique role du compte (ES-AUZ-03)
 * @param enabled      un compte desactive ne peut pas se connecter, mais existe encore
 */
public record UserAccount(TenantId tenant, String username, String passwordHash,
                          String role, boolean enabled) {

    public UserAccount {
        if (tenant == null) {
            throw new IllegalArgumentException("le locataire est obligatoire");
        }
        if (username == null || username.isBlank()
                || passwordHash == null || passwordHash.isBlank()) {
            throw new IllegalArgumentException("compte incomplet");
        }
        if (!Roles.isKnown(role)) {
            throw new IllegalArgumentException("role inconnu : " + role);
        }
    }
}
