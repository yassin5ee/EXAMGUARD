# Distribution persistante en développement

Le module API utilise un DataSource WildFly et PostgreSQL 18. La base conserve les
sessions, les versions, les exemplaires, les preuves et les reçus. Les PDF sont
chiffrés dans un répertoire local privé avant la validation de la transaction.
Le journal conserve les opérations métier de ce parcours dans une chaîne SHA-256
par établissement, avec une protection en ajout seul et des acteurs pseudonymisés.

## PostgreSQL

Créer une base de développement `examguard` et un compte de service distinct du
propriétaire. Avec `psql` connecté en tant qu'administrateur local :

```sql
CREATE ROLE examguard_app LOGIN;
\password examguard_app
CREATE DATABASE examguard;
```

Depuis la racine du dépôt, appliquer la migration une fois en tant que propriétaire :

```text
psql -U postgres -d examguard -v ON_ERROR_STOP=1 -f deploy/db/001-exam-distribution.sql
```

Dans la base `examguard`, accorder au compte applicatif les droits utilisés par
les opérations JDBC :

```sql
GRANT USAGE ON SCHEMA examguard TO examguard_app;
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA examguard TO examguard_app;
GRANT UPDATE (published_at, revoked_at) ON examguard.exam_sessions TO examguard_app;
GRANT UPDATE (download_count) ON examguard.exam_copies TO examguard_app;
```

## Clés et WildFly

Utiliser un répertoire hors de l'arborescence web et du dépôt. Le compte WildFly
doit pouvoir y écrire les PDF chiffrés et lire le magasin de clés. Initialiser le
PKCS#12 avec `keytool` du JDK 25. Les deux commandes demandent le même mot de passe.

```text
keytool -genseckey -alias examguard-pdf-v1 -keyalg AES -keysize 256 -storetype PKCS12 -keystore examguard-distribution.p12
keytool -genkeypair -alias examguard-proof-v1 -keyalg Ed25519 -dname CN=ExamGuard-Distribution -validity 3650 -storetype PKCS12 -keystore examguard-distribution.p12
```

Définir `EXAMGUARD_DISTRIBUTION_KEYSTORE_PASSWORD` et `EXAMGUARD_DB_PASSWORD`
dans l'environnement du processus WildFly. Passer les chemins absolus dans les
options JVM du serveur :

| Propriété JVM | Valeur |
|---|---|
| `examguard.distribution.files` | Répertoire privé des documents chiffrés |
| `examguard.distribution.keystore` | Chemin du PKCS#12 |
| `examguard.distribution.key-version` | `1` pour les alias `-v1` |

Conserver les anciens alias si le numéro de clé active change. Les documents,
preuves et reçus existants restent liés à la version de clé utilisée à l'émission.
Le PKCS#12 externe est le fournisseur de clés de ce parcours de développement.

Télécharger le pilote PostgreSQL JDBC `42.7.15`. Dans la CLI WildFly connectée au
serveur local, déployer le JAR et créer un DataSource hors JTA. Le service effectue
la validation et l'annulation des transactions JDBC.

```text
deploy /chemin/vers/postgresql-42.7.15.jar
/subsystem=datasources/data-source=ExamGuardDS:add(jndi-name=java:/jdbc/ExamGuardDS,driver-name=postgresql-42.7.15.jar,connection-url="jdbc:postgresql://127.0.0.1:5432/examguard",user-name=examguard_app,credential-reference={clear-text="${env.EXAMGUARD_DB_PASSWORD}"},jta=false)
/subsystem=datasources/data-source=ExamGuardDS:test-connection-in-pool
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
| Télécharger | `GET /exam-copies/{copyId}/download` | Jeton du responsable destinataire |
| Vérifier | `POST /exam-copies/verify?copyId={copyId}` | Corps `application/pdf`, jeton auditeur |
| Identifier | `POST /exam-copies/identify` | Corps `application/pdf`, jeton auditeur |

Publier à partir d'un examen fictif et de deux comptes du même établissement.
Pendant la fenêtre de distribution, le destinataire obtient son PDF et l'en-tête
`X-ExamGuard-Receipt-Id`. Après redémarrage de WildFly avec les mêmes clés, le
même `copyId` reste vérifiable. Vérifier aussi que la quatrième demande du
destinataire est refusée et que l'autre destinataire obtient `404` sur cette copie.
Une publication répétée pour le même ensemble de destinataires retourne les mêmes
identifiants. Une révocation ferme le téléchargement et conserve les preuves.

Les tests PostgreSQL sont activés avec `-Dexamguard.test.jdbcUrl=<URL JDBC>` et les
variables `EXAMGUARD_TEST_DB_USER` et `EXAMGUARD_TEST_DB_PASSWORD`. Utiliser une base
de test distincte ayant reçu la migration et lancer `mvnw verify`.
