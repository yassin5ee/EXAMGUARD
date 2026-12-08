# Distribution persistante en développement

Le module API utilise un DataSource WildFly et PostgreSQL 18. La base conserve les
sessions, les versions, les exemplaires, les preuves et les reçus. Les PDF sont
chiffrés dans un répertoire local privé avant la validation de la transaction.
Le journal conserve les opérations métier de ce parcours dans une chaîne SHA-256
par établissement, avec une protection en ajout seul et des acteurs pseudonymisés.

## PostgreSQL

Créer une base de développement `examguard` et deux comptes de service distincts
du propriétaire. Avec `psql` connecté en tant qu'administrateur local :

```sql
CREATE ROLE examguard_app LOGIN;
\password examguard_app
CREATE ROLE examguard_iam LOGIN;
\password examguard_iam
CREATE DATABASE examguard;
```

Depuis la racine du dépôt, appliquer les migrations dans l'ordre en tant que
propriétaire. Sur une base existante, appliquer uniquement les migrations manquantes.

```text
psql -U postgres -d examguard -v ON_ERROR_STOP=1 -f deploy/db/001-exam-distribution.sql
psql -U postgres -d examguard -v ON_ERROR_STOP=1 -f deploy/db/002-iam-accounts.sql
psql -U postgres -d examguard -v ON_ERROR_STOP=1 -f deploy/db/003-exam-copy-recipient-index.sql
```

Dans la base `examguard`, donner à chaque module les droits utilisés par ses requêtes.

```sql
GRANT USAGE ON SCHEMA examguard TO examguard_app, examguard_iam;
GRANT SELECT, INSERT ON examguard.exam_sessions, examguard.exam_versions,
    examguard.exam_copies, examguard.download_receipts, examguard.audit_events TO examguard_app;
GRANT UPDATE (published_at, revoked_at) ON examguard.exam_sessions TO examguard_app;
GRANT UPDATE (download_count) ON examguard.exam_copies TO examguard_app;
GRANT SELECT ON examguard.exam_officer_directory TO examguard_app;
GRANT SELECT ON examguard.iam_accounts TO examguard_iam;
```

Pour peupler l'annuaire en local, utiliser l'outil `HashPassword` de la
[configuration OAuth](../../README.md#créer-un-compte-et-une-clé-de-signature).
Réutiliser l'empreinte Argon2id PHC issue de l'ancien fichier d'annuaire si le
compte existe déjà. Insérer la partie `$argon2id$…` dans `password_hash`.
Les identifiants sont enregistrés en minuscules dans PostgreSQL.

Avec `psql` en tant que propriétaire de la base, la commande `\prompt` alimente
la variable SQL avec l'empreinte d'un compte de test.

```sql
\prompt 'Empreinte PHC du compte de test amal ' amal_hash
INSERT INTO examguard.iam_accounts (tenant, username, password_hash, role, enabled)
VALUES ('supcom', 'amal', :'amal_hash', 'RESPONSABLE_EXAMEN', true);
\unset amal_hash
```

Répéter cette étape avec un compte `ENSEIGNANT` dans le même établissement pour
créer et publier une session de test. Le compte de l'API consulte uniquement la
vue des responsables actifs. Le compte IAM lit les empreintes pour authentifier
les utilisateurs.

## Clés et WildFly

Utiliser un répertoire hors de l'arborescence web et du dépôt. Le compte WildFly
doit pouvoir y écrire les PDF chiffrés et lire le magasin de clés. Initialiser le
PKCS#12 avec `keytool` du JDK 25. Les trois commandes demandent le même mot de passe.

```text
keytool -genseckey -alias examguard-pdf-v1 -keyalg AES -keysize 256 -storetype PKCS12 -keystore examguard-distribution.p12
keytool -genkeypair -alias examguard-proof-v1 -keyalg Ed25519 -dname CN=ExamGuard-Distribution -validity 3650 -storetype PKCS12 -keystore examguard-distribution.p12
keytool -genkeypair -alias examguard-manifest-v1 -keyalg Ed25519 -dname CN=ExamGuard-Manifest -validity 3650 -storetype PKCS12 -keystore examguard-distribution.p12
```

**Mise à jour F-08**. Pour un magasin existant, sauvegarder le PKCS#12 hors
du dépôt, vérifier le chemin configuré et les alias avec `keytool -list -keystore
examguard-distribution.p12`. Si la clé de manifeste manque, exécuter uniquement
la troisième commande dans le dossier du magasin, en adaptant le nom du fichier
et le suffixe à la version active. Redémarrer WildFly après mise à jour. Conserver
les anciennes clés. La même clé Ed25519 ne peut pas signer les preuves et les
manifestes. Si l’alias du manifeste manque, les nouvelles publications renvoient
HTTP 503 `SEAL_UNAVAILABLE`. Les anciens PDF restent accessibles et leur preuve
détachée reste vérifiable. Aucune migration SQL supplémentaire n’est requise.

Définir `EXAMGUARD_DISTRIBUTION_KEYSTORE_PASSWORD`, `EXAMGUARD_DB_PASSWORD` et
`EXAMGUARD_IAM_DB_PASSWORD` dans l'environnement du processus WildFly. Passer les
paramètres suivants dans les options JVM du serveur.

| Propriété JVM | Valeur |
|---|---|
| `examguard.distribution.files` | Répertoire privé des documents chiffrés |
| `examguard.distribution.keystore` | Chemin du PKCS#12 |
| `examguard.distribution.key-version` | `1` pour les alias `-v1` |
| `examguard.iam.datasource` | `java:/jdbc/ExamGuardIamDS` pour l'annuaire PostgreSQL |

Conserver les anciens alias si le numéro de clé active change. Les documents,
preuves et reçus existants restent liés à la version de clé utilisée à l'émission.
Le PKCS#12 externe est le fournisseur de clés de ce parcours de développement.

Télécharger le pilote PostgreSQL JDBC `42.7.15`. Dans la CLI WildFly connectée au
serveur local, déployer le JAR et créer les deux DataSources hors JTA. Le service
de distribution gère ses transactions JDBC.

```text
deploy /chemin/vers/postgresql-42.7.15.jar
/subsystem=datasources/data-source=ExamGuardDS:add(jndi-name=java:/jdbc/ExamGuardDS,driver-name=postgresql-42.7.15.jar,connection-url="jdbc:postgresql://127.0.0.1:5432/examguard",user-name=examguard_app,credential-reference={clear-text="${env.EXAMGUARD_DB_PASSWORD}"},jta=false)
/subsystem=datasources/data-source=ExamGuardDS:test-connection-in-pool
/subsystem=datasources/data-source=ExamGuardIamDS:add(jndi-name=java:/jdbc/ExamGuardIamDS,driver-name=postgresql-42.7.15.jar,connection-url="jdbc:postgresql://127.0.0.1:5432/examguard",user-name=examguard_iam,credential-reference={clear-text="${env.EXAMGUARD_IAM_DB_PASSWORD}"},jta=false)
/subsystem=datasources/data-source=ExamGuardIamDS:test-connection-in-pool
```

Déployer `api-1.0.war` et `iam-1.0.war` selon le [guide WildFly](../README.md).
L'API attend le jeton PASETO délivré par IAM. Le segment `{tenant}` doit
correspondre à l'établissement du jeton.

## Parcours à vérifier

Les chemins commencent par `/api/t/{tenant}`.

| Opération | Route | Entrée |
|---|---|---|
| Créer une session | `POST /exam-sessions` | JSON avec `title`, `subject`, `examAt`, `opensAt`, `closesAt` (instants ISO 8601) |
| Consulter sa session | `GET /exam-sessions/{sessionId}` | Jeton enseignant propriétaire |
| Déposer une version | `POST /exam-sessions/{sessionId}/versions` | Corps `application/pdf` |
| Publier | `POST /exam-sessions/{sessionId}/publish` | JSON `{"recipientIds":["amal","sami"]}` |
| Révoquer | `POST /exam-sessions/{sessionId}/revoke` | Jeton enseignant propriétaire |
| Consulter mes exemplaires | `GET /exam-copies` | Jeton du responsable, paramètres facultatifs `limit` et `after` |
| Télécharger | `GET /exam-copies/{copyId}/download` | Jeton du responsable destinataire |
| Vérifier | `POST /exam-copies/verify?copyId={copyId}` | Corps `application/pdf`, jeton auditeur |
| Identifier | `POST /exam-copies/identify` | Corps `application/pdf`, jeton auditeur |

Publier à partir d'un examen fictif et de deux responsables actifs du même
établissement. Employer les identifiants enregistrés en minuscules. Un compte
inconnu, inactif, d'un autre rôle ou d'un autre établissement donne
`400 INVALID_RECIPIENTS` et la session reste en brouillon. Corriger la liste et
relancer la publication.

Chaque responsable peut appeler `GET /exam-copies` pour retrouver ses exemplaires
publiés dans son établissement. La réponse `copies` contient `copyId`, `sessionId`,
`title`, `subject`, `examAt`, `opensAt`, `closesAt`, `availability`,
`remainingDownloads` et le chemin relatif `downloadUrl`. Les dates sont en UTC.
La disponibilité indique `UPCOMING`, `AVAILABLE`, `CLOSED`, `REVOKED` ou
`DOWNLOAD_LIMIT`. Le quota restant est affiché même si la fenêtre n'est pas ouverte.
La consultation conserve le quota. Le téléchargement contrôle à nouveau la
disponibilité et les droits au moment de la requête.

La liste est triée par date d'épreuve décroissante puis par `copyId` décroissant.
`limit` est compris entre 1 et 100 et vaut 25 par défaut. Si la réponse contient
`nextCursor`, le transmettre en `after` à la requête suivante. Un curseur inconnu
ou hors du périmètre du responsable donne une liste vide. Un curseur mal formé
ou une limite invalide donne HTTP 400.

Pendant la fenêtre de distribution, le destinataire obtient son PDF et l'en-tête
`X-ExamGuard-Receipt-Id`. Après redémarrage de WildFly avec les mêmes clés, le
même `copyId` reste vérifiable. Vérifier aussi que la quatrième demande du
destinataire est refusée et que l'autre destinataire obtient `404` sur cette copie.
Une publication répétée pour le même ensemble de destinataires retourne les mêmes
identifiants. Une révocation ferme le téléchargement et conserve les preuves.

Pour exécuter les tests PostgreSQL, lancer `mvnw verify` avec les propriétés
`-Dexamguard.test.jdbcUrl=<URL JDBC>` et `-Dexamguard.iam.test.jdbcUrl=<URL JDBC>`.
Définir les variables `EXAMGUARD_TEST_DB_USER` et `EXAMGUARD_TEST_DB_PASSWORD`
pour une base de test distincte ayant reçu les migrations.
