# ExamGuard

ExamGuard protège la distribution numérique des sujets d’examen universitaires entre leur dépôt et leur remise aux responsables d’examen. Le projet produit des exemplaires individualisés, contrôle leur intégrité et aide à examiner un fichier retrouvé après une divulgation. Le périmètre métier porte sur les sujets, leur distribution et les investigations associées.

**État au 1er décembre 2026.** Le socle Java et Maven, la CI, la démonstration d’émission et de contrôle des PDF, ainsi que leur empreinte géométrique figurent sur `main`. Les quatre hôtes Azure ont été validés après un déploiement manuel. Le parcours métier repose encore sur des comptes de démonstration et un stockage en mémoire. Un test de déploiement sur un runner temporaire est disponible dans les modifications locales du workflow. Sa première exécution sur GitHub et la livraison automatisée vers Azure restent à valider.

## Acteurs et parcours prévu

| Rôle | Responsabilité dans le projet | Couverture actuelle |
| --- | --- | --- |
| `ENSEIGNANT` | Créer une session d’examen, déposer et versionner le sujet, désigner les responsables, valider ou révoquer la distribution | Dépôt d’un PDF et émission d’une copie pour un destinataire dans la démonstration |
| `RESPONSABLE_EXAMEN` | Télécharger l’exemplaire attribué pendant la fenêtre de distribution, dans la limite prévue, et obtenir un reçu | Téléchargement réservé au compte auquel la copie a été attribuée |
| `AUDITEUR` | Examiner un fichier retrouvé, consulter les preuves et produire un rapport d’investigation | Vérification avec identifiant de copie et recherche sans identifiant |
| `ADMINISTRATEUR` | Gérer les comptes et les rôles avec des droits séparés de la distribution et de l’investigation | Constante de rôle et page d’accueil statique sur l’hôte admin |

Le parcours cible prévoit une distribution à **1 à 50 responsables** pour un sujet, une fenêtre de téléchargement et des reçus signés. La conception prévoit un rôle par compte, une gestion administrative des comptes et une trace des opérations critiques. Le flux de démonstration suit le même principe d’attribution individuelle avec une capacité volontairement limitée.

Un résultat d’identification associe un fichier à une **distribution**. La copie a pu être transférée ou dérobée après le téléchargement. L’indice technique reste à interpréter avec les preuves et le contexte de l’investigation. [Recueil des besoins v2](../docs/recueil_des_besoins_version_2.pdf) · [Cahier des charges v2](../docs/cahier_des_charges_version_2.pdf)

## Architecture

Le backend utilise **Java 25**, **Jakarta EE 11**, **WildFly 42** et **Maven**. Jakarta REST expose les ressources HTTP, CDI fournit les composants applicatifs, et Apache PDFBox lit et réécrit les PDF. Une seule instance **WildFly** héberge les deux applications Java et les deux pages statiques. Undertow sélectionne l’hôte virtuel à partir du nom demandé. Elytron fournit le contexte TLS commun.

```mermaid
flowchart LR
    N["Navigateur ou client HTTP"] -->|HTTPS| W["WildFly · Undertow et Elytron"]
    W --> F["Frontoffice statique"]
    W --> AD["Interface admin statique"]
    W --> API["API métier · api-1.0.war"]
    W --> IAM["IAM · iam-1.0.war"]
    F -->|Sonde de disponibilité| API
    AD -->|Sonde de disponibilité| IAM
    API --> P["PDFBox et moteur d’empreinte"]
    API --> S["Registre de démonstration en mémoire"]
```

### Modules du backend

| Module Maven | Rôle actuel |
| --- | --- |
| `examguard-domain` | Constantes des rôles métier utilisées dans les annotations d’accès. |
| `examguard-crypto` | Génération de nonces GCM aléatoires de 96 bits avec `SecureRandom`. |
| `examguard-marking` | Dérivation du code d’empreinte, analyse du texte et de la géométrie des PDF, insertion et détection de l’empreinte dans les espacements. |
| `examguard-api` | Application `api-1.0.war`. Sonde de disponibilité, ressources d’émission, de téléchargement, de vérification et d’identification, stockage en mémoire et preuves cryptographiques. |
| `examguard-iam` | Application `iam-1.0.war`. Sonde de disponibilité et emplacement du futur serveur d’autorisation OAuth 2.1. |
| `examguard-arch-tests` | Règles ArchUnit qui vérifient la déclaration explicite des contrôles d’accès sur les méthodes REST. |

Le [POM parent](../pom.xml) fixe la version de Java, les modules et les noms des WAR. Les répertoires [frontoffice](../frontends/frontoffice/) et [admin](../frontends/admin/) contiennent actuellement des pages HTML de diagnostic. Elles affichent le nom d’hôte et le chemin demandé et interrogent les sondes via CORS. Les interfaces React/PWA complètes figurent dans la conception.

### Hôtes et adresses utilisées

| Service | Développement | Azure | Contenu ou route de contrôle |
| --- | --- | --- | --- |
| Frontoffice | `examguard.local` | `examguard.tr3m0x.me` | Page statique `/` |
| Administration | `admin.examguard.local` | `admin.examguard.tr3m0x.me` | Page statique `/` |
| API métier | `api.examguard.local` | `api.examguard.tr3m0x.me` | `api-1.0.war` et `GET /api/health` |
| IAM | `iam.examguard.local` | `iam.examguard.tr3m0x.me` | `iam-1.0.war` et `GET /iam/health` |

- **Adresse publique de la VM.** Les quatre enregistrements DNS de type A pointent vers `68.221.172.218`.
- **Adresse de gestion locale.** `deploy.sh` appelle le contrôleur WildFly sur `127.0.0.1:9990` depuis la machine qui exécute WildFly. Sur Azure, cette machine est la VM. Dans le test GitHub, c’est le runner.
- **URL des sondes.** Les chemins `/api/health` et `/iam/health` vérifient les applications après leur chargement. Le transfert des WAR sur Azure passe par un accès de déploiement séparé.
- **Configuration par environnement.** `configure.sh` choisit les fichiers `.properties`, applique dans l’ordre les scripts CLI qui définissent les hôtes et les filtres, configure TLS et recharge WildFly. `deploy.sh` charge les deux WAR dont les noms correspondent aux modules associés aux hôtes API et IAM. [Configuration des hôtes](../deploy/README.md) · [Script de déploiement](../deploy/bin/deploy.sh)

## Flux de démonstration du PDF

1. L’enseignant transmet le PDF source et le nom du compte du responsable. Le serveur contrôle la taille, la structure et la possibilité de marquer le document.
2. Le serveur associe le PDF à un `examId` interne à partir du condensé SHA-256 des octets de l’original. Un dépôt aux octets identiques réutilise cet identifiant tant que son sujet reste dans le registre de démonstration.
3. Chaque émission reçoit un nouveau `copyId`. L’empreinte est dérivée pour cette distribution, puis inscrite dans les espacements entre les mots.
4. Le serveur calcule le condensé SHA-256 du PDF produit et crée une preuve Ed25519. Le PDF marqué et l’original sont enregistrés chiffrés dans le registre en mémoire.
5. Le responsable authentifié récupère le PDF si son nom de compte correspond au destinataire enregistré pour cette copie. Un autre responsable reçoit la même réponse `404` que pour une copie absente.
6. L’auditeur transmet le fichier avec un `copyId` pour le vérifier, ou sans identifiant pour rechercher un exemplaire d’origine. [Démonstration C-I-D](../deploy/README.md) · [Registre des copies](../backend/examguard-api/src/main/java/tn/supcom/examguard/api/copies/ExamCopyStore.java)

### Identifiants et preuves

| Donnée | Signification |
| --- | --- |
| `examId` | UUID interne du sujet original. Le registre de démonstration associe cet UUID aux octets de l’original. |
| `copyId` | UUID unique d’une émission. Il identifie une distribution, même si le même responsable reçoit une autre copie du même original. |
| `recipientId` | Nom du compte associé à la copie dans le registre. Le téléchargement compare cette valeur au principal authentifié par WildFly. |
| Empreinte géométrique | Code de 64 bits dérivé de `examId` et de `copyId` avec une clé de marquage. Le document transporte le code, et le registre établit le lien avec la distribution. |
| SHA-256 | Condensé des octets de l’original ou de la copie finale. Il sert à reconnaître une correspondance exacte. |
| Preuve Ed25519 | Signature détachée d’un objet JSON de schéma fixe contenant `copyId`, `examId`, le domaine `EG/FILE/1` et les deux condensés. Le registre de démonstration conserve la preuve. |

## Contrat des API actuelles

Les sondes publiques renvoient **HTTP 200** et `{"status":"UP"}`. Elles prouvent que le WAR répond sur son hôte. Les routes métier s’activent avec `-Dexamguard.copies.demo.enabled=true` au démarrage. La démonstration utilise **HTTP Basic sur HTTPS**, des comptes applicatifs WildFly et les rôles déclarés dans `web.xml` et `@RolesAllowed`. Le module IAM expose actuellement sa sonde de disponibilité. [Ressources métier](../backend/examguard-api/src/main/java/tn/supcom/examguard/api/copies/ExamCopyResource.java) · [Sécurité RESTEasy](../backend/examguard-api/src/main/webapp/WEB-INF/web.xml)

Pour les requêtes métier POST, le PDF est envoyé comme **corps binaire brut** avec `Content-Type: application/pdf`. L’identifiant de destinataire ou de copie passe dans la requête quand la route l’exige.

| Méthode et chemin | Qui | Entrée | Résultat principal |
| --- | --- | --- | --- |
| `GET /api/health` | Public | Aucune | `200`, `{"status":"UP"}` sur l’hôte API |
| `GET /iam/health` | Public | Aucune | `200`, `{"status":"UP"}` sur l’hôte IAM |
| `POST /api/exam-copies?recipientId=<compte>` | `ENSEIGNANT` | PDF source et nom du compte destinataire | `201 Created`, JSON `copyId` et `downloadUrl`, en-tête `Location` |
| `GET /api/exam-copies/{copyId}/download` | `RESPONSABLE_EXAMEN` | UUID de copie | `200`, pièce jointe `exam-copy.pdf` pour le destinataire prévu |
| `POST /api/exam-copies/verify?copyId=<uuid>` | `AUDITEUR` | UUID connu et PDF à comparer | `200`, JSON avec le `verdict` |
| `POST /api/exam-copies/identify` | `AUDITEUR` | PDF à examiner | `200`, JSON avec le `verdict` et, en cas de correspondance, le `copyId` |

Le dépôt accepte un PDF non chiffré de **1 à 50 pages** et d’au plus **20 Mio**. Un identifiant mal formé ou un corps manquant donne `400`, un corps trop volumineux `413`, un PDF lisible mais incompatible avec le marquage `422 PDF_NOT_MARKABLE`, et le registre plein `503`. Le prototype conserve **quatre copies au total par instance**. Les réponses métier produites par la ressource incluent `Cache-Control: no-store`.

### Scénario de vérification et d’identification

Un même sujet est émis pour les comptes fictifs `amal` et `sami`. Le registre conserve le même `examId` et deux `copyId` distincts. Chaque responsable peut télécharger sa propre copie. L’auditeur peut obtenir les résultats suivants.

| Requête | Situation | Résultat |
| --- | --- | --- |
| `verify` | L’identifiant désigne la copie d’Amal et les octets reçus sont identiques à ceux de la copie signée | `VALID` |
| `verify` | La preuve enregistrée est valide et le fichier transmis a changé d’un octet | `HASH_MISMATCH` |
| `verify` | La preuve enregistrée ne peut pas être validée | `INDETERMINATE` |
| `identify` | Le PDF transmis est exactement la copie de Sami et sa preuve est valide | `EXACT_MATCH` avec son `copyId` |
| `identify` | Le PDF a été réenregistré, sa géométrie est suffisamment préservée et une seule empreinte enregistrée correspond | `FINGERPRINT_HINT` avec son `copyId` |
| `identify` | Aucun signal fiable ou une correspondance ambiguë | `INDETERMINATE` |

`verify` répond à la question de l’intégrité d’une copie connue. `identify` cherche d’abord une correspondance exacte sur SHA-256. Si cette recherche échoue, il compare la géométrie du PDF à celle des originaux conservés et recherche une empreinte associée à une copie signée. Un `FINGERPRINT_HINT` oriente l’investigation vers cet exemplaire. [Vérification et identification dans le registre](../backend/examguard-api/src/main/java/tn/supcom/examguard/api/copies/ExamCopyStore.java)

## Protection des documents

### Empreinte du destinataire disponible

Le moteur dérive une clé par examen avec **HKDF-SHA-256**. Il calcule ensuite un **HMAC-SHA-256** sur l’identifiant de distribution, prend 48 bits du résultat et ajoute un **CRC-16**. Le CRC détecte des erreurs de lecture. La confirmation d’une correspondance s’appuie sur le code recalculé avec la clé et sur la preuve enregistrée.

Le code est répété sur les emplacements utilisables du PDF. Le moteur exige au moins **192 positions** pour les trois occurrences d’un code de 64 bits. Il déplace certains mots horizontalement de **0,40 point au plus**, conserve le texte et les extrémités des lignes, puis contrôle le PDF réécrit. À la détection, il compare le texte normalisé et les espacements avec l’original et agrège les observations avant de valider le CRC. Les tests couvrent des transformations contrôlées avec mise à l’échelle et translation. Un scan, une photo, une remise en page ou des espacements trop modifiés peuvent conduire à `INDETERMINATE`. [Code d’empreinte](../backend/examguard-marking/src/main/java/tn/supcom/examguard/marking/fingerprint/FingerprintCode.java) · [Moteur PDF](../backend/examguard-marking/src/main/java/tn/supcom/examguard/marking/fingerprint/PdfFingerprint.java)

### Chiffrement et signature de démonstration

Chaque original distinct et chaque PDF marqué reçoit une clé **AES-256-GCM**, un nonce aléatoire de 96 bits et une étiquette d’authentification de 128 bits. L’UUID de l’objet sert de donnée associée (AAD) pour lier le document chiffré à son identifiant. La signature Ed25519 protège les condensés et les identifiants de la preuve. Les documents chiffrés, la preuve et les clés résident en mémoire. Un redémarrage ou un redéploiement réinitialise ce registre. Les essais utilisent des PDF fictifs. [Stockage chiffré et preuve](../backend/examguard-api/src/main/java/tn/supcom/examguard/api/copies/ExamCopyStore.java)

### Autres marques prévues

| Technique | Objectif dans la conception | État |
| --- | --- | --- |
| **Fingerprinting** | Distinguer les exemplaires d’un même sujet et orienter une investigation vers une distribution précise | Dérivation, insertion géométrique et détection intégrées à l’API de démonstration |
| **Watermarking** | Identifier l’examen grâce à un filigrane de 48 bits commun aux exemplaires, dans un bandeau d’image | DWT de Haar, DCT 8 × 8 et quantification QIM prévues |
| **Stéganographie** | Dissimuler un manifeste signé et chiffré dans un support PNG | LSB matching et scellement du manifeste prévus |

Le rapport cible combine les indices disponibles et distingue une correspondance exacte, des marques concordantes, un indice isolé, un examen seul et un résultat indéterminé. Le prototype expose les verdicts JSON des deux opérations REST. La preuve détachée du prototype et le manifeste stéganographique prévu sont deux composants du dispositif de preuve. [Annexe de sécurité](../docs/annexe_de_s%C3%A9curit%C3%A9.pdf)

## Transport, hébergement et recette

| Sujet | Développement | Azure |
| --- | --- | --- |
| Certificat | **mkcert** et autorité de confiance locale pour les quatre noms `.local` | **Let’s Encrypt** émet un certificat ECDSA P-384 avec les quatre noms DNS explicites. **Certbot** demande et renouvelle ce certificat. |
| Magasin de clés | `examguard-dev.p12`, préparé par `make-dev-cert.sh` | `examguard-prod.p12`, créé par `make-prod-keystore.sh` à partir du certificat et de la clé émis |
| Ports HTTP et HTTPS | 8080 et 8443 par défaut | 80 pour la redirection et la validation Certbot, 443 pour HTTPS |
| Gestion WildFly | Boucle locale sur 9990 | Boucle locale sur 9990, atteinte depuis la VM |
| Configuration | `configure.sh dev` | `configure.sh prod` |

En production, le contexte Elytron accepte **TLS 1.3 uniquement** avec les suites configurées dans `40-tls.cli`. Le port 80 redirige vers HTTPS, et le port 443 sert l’en-tête HSTS `max-age=63072000; includeSubDomains`. Les filtres CORS reflètent les origines HTTPS qui correspondent au domaine ExamGuard et permettent les requêtes avec identifiants dans ce périmètre. Le contrôle des rôles et de l’appartenance aux copies se fait ensuite côté application.

La recette Azure du **1er décembre 2026** a confirmé les quatre réponses **HTTP 200**, les deux réponses `{"status":"UP"}`, le certificat Let’s Encrypt à quatre noms, TLS 1.3 et le rejet de TLS 1.2. Elle a également confirmé la redirection du frontoffice, HSTS, les origines attendues et le cloisonnement du chemin `/api/health` sur l’hôte IAM. Le scan SSL Labs du **frontoffice** a donné **A**. Le scan final de l’API et les vérifications CAA, CRL et renouvellement complet font partie des contrôles à finaliser. Le guide fixe **A+** comme objectif pour l’analyse externe de l’API. [Guide de production et recette](../deploy/PROD.md) · [Contexte TLS](../deploy/wildfly/cli/40-tls.cli)

Le service WildFly est activé au démarrage de la VM. Le code, les WAR et le magasin TLS restent sur le disque lorsque la VM est désallouée. Après un démarrage Azure, la recette peut vérifier les quatre URLs publiques. Les sondes suivantes doivent répondre `200` avec `{"status":"UP"}`.

```bash
curl -fsS https://api.examguard.tr3m0x.me/api/health
curl -fsS https://iam.examguard.tr3m0x.me/iam/health
```

## CI/CD et dernier jalon de livraison

### CI disponible sur GitHub

Le workflow `CI` se déclenche sur les pull requests, les pushs vers `main` et une exécution manuelle. Le job Maven utilise Java 25 et lance `./mvnw -B -ntp verify`, ce qui compile, exécute les tests et construit les WAR. Un job Gitleaks analyse l’historique Git complet et l’arbre de travail. GitHub conserve les rapports Surefire et l’artefact `deployables` pendant 14 jours. Cet artefact contient précisément `api-1.0.war` et `iam-1.0.war`.

### Test de déploiement sur un runner

Le changement local de `ci.yml` ajoute l’option manuelle `deployment_test`. Le job attend le succès de la compilation, des tests et du scan de secrets. Il télécharge les WAR de cette exécution, démarre un WildFly temporaire sur le runner Ubuntu, génère le certificat de développement avec mkcert et lance `deploy.sh dev`. Les deux sondes HTTPS doivent répondre `UP` sur les hôtes de développement. L’instance temporaire prend fin avec le job.

Le workflow passe la validation de syntaxe et le parcours WildFly a été reproduit localement avec succès. Le premier passage du job complet sur GitHub reste à valider. La VM Azure peut rester désallouée pendant ce test. [Workflow CI et option de déploiement](../.github/workflows/ci.yml)

### Livraison vers Azure à automatiser

Le déploiement Azure des deux WAR est actuellement exécuté à la main avec `deploy.sh prod`. Le premier scénario CD Azure peut être déclenché à la demande sur une VM en marche. Il doit effectuer les étapes suivantes.

1. Sélectionner les deux WAR issus d’un **même run CI réussi sur `main`** et conserver le SHA du commit livré.
2. Transférer ces WAR à la VM via un accès de déploiement autorisé, avec identité dédiée et vérification de la clé d’hôte SSH.
3. Exécuter le script `deploy.sh prod` sur la VM afin que le CLI contacte le contrôleur WildFly en boucle locale.
4. Vérifier les statuts des deux déploiements et leurs sondes HTTPS publiques. Conserver la paire de WAR précédente pour une restauration coordonnée en cas d’échec.

**Le dernier jalon CI/CD est un run GitHub qui livre réellement les deux artefacts testés sur Azure et valide les deux sondes publiques après livraison.** Le job temporaire valide la répétabilité du déploiement de test. Le lien entre ce workflow et la VM constitue le travail restant pour la livraison Azure. [Script WildFly](../deploy/bin/deploy.sh) · [Déploiement et recette](../deploy/PROD.md)

## Vérification locale

Le build utilise le wrapper Maven du dépôt et Java 25.

```bash
./mvnw -B clean verify
```

```powershell
.\mvnw.cmd -B clean verify
```

Le build de référence a exécuté **12 tests** sans échec. Les tests couvrent la taille et l’unicité sur 100 000 tirages des nonces, les codes d’empreinte, la conservation de la géométrie, la capacité minimale, la vérification après modification d’un octet, le contrôle du destinataire, l’identification de plusieurs copies et la déclaration des annotations de sécurité.

Pour la démonstration métier, le guide détaille la préparation du WildFly local, des noms `.local`, du certificat mkcert et des trois comptes de test. Un scénario minimal émet deux exemplaires d’un PDF fictif textuel, tente un téléchargement depuis le mauvais compte, puis compare les verdicts après téléchargement et réenregistrement. [Tests du backend](../backend/) · [Procédure de démonstration](../deploy/README.md)

## Prochaines étapes du produit

| Priorité | Travail restant | Preuve attendue |
| --- | --- | --- |
| **Livraison et exploitation** | Exécuter le test GitHub, connecter le CD à Azure, tracer la version déployée et tester la restauration des deux WAR. Vérifier les hooks de renouvellement du PKCS#12, CAA, CRL et la recette externe de l’API. | Déploiement GitHub vers Azure vérifié et redémarrage avec les services et le bon certificat. |
| **Identité et contrôle d’accès** | Développer OAuth 2.1 avec Authorization Code et PKCE, l’émission de jetons PASETO v4.public, le traitement des mots de passe SHA3-224 côté client et Argon2id côté serveur prévu par la conception, et TOTP pour les rôles privilégiés. Appliquer le refus par défaut et les contrôles de rôle et d’objet sur tous les flux. | Connexion complète et tests négatifs sur les rôles, les objets d’un autre compte et le rejeu. |
| **Données et clés** | Relier WildFly à PostgreSQL, ajouter les transactions et le stockage chiffré des documents hors racine web, et gérer les clés versionnées dans Elytron Credential Store. | Les distributions et preuves survivent aux redémarrages et chaque objet reste lié à son propriétaire et à sa clé. |
| **Distribution et investigation** | Ajouter les sessions, versions, fenêtres de remise, quotas, reçus et révocations. Intégrer le filigrane fréquentiel, le sceau stéganographique et le rapport gradué. | Flux complet du dépôt à l’investigation, suivi d’un résultat explicable sur PDF intact, modifié ou ambigu. |
| **Audit et erreurs** | Journal d’audit en ajout seul avec chaîne de condensats et ancres signées. Événements horodatés, corrélés et pseudonymisés. Gestion centralisée des erreurs REST, par exemple avec Problem Details. | Détection d’une altération du journal et réponses publiques sobres sur les échecs attendus. |
| **Disponibilité et vérification de sécurité** | Taille et temps maximum côté Undertow, prévalidation des images, files et workers bornés, protection anti-automatisation, analyse des dépendances et tests d’intégration négatifs. | Rejets maîtrisés pour les fichiers hors limites et rafales, et banc automatisé de robustesse avec mesures de détection et de faux positifs. |
| **Frontends et durcissement** | Remplacer les pages statiques par les PWA, intégrer authentification et parcours métier, ajouter CSP, renforcer la gestion et retirer les services par défaut inutiles. | Parcours navigateur complet et règles de durcissement vérifiées. |

Les seuils des PDF v2 sont des **critères de recette**. Ils incluent un corpus de copies attendu à 100 % d’identification exacte sur fichiers intacts, une cible de 95 % pour le réenregistrement simple, et des seuils de qualité et de récupération pour le filigrane. Le banc automatisé sur corpus reste nécessaire pour mesurer ces objectifs. [Exigences de sécurité et plan de recette](../docs/recueil_des_besoins_version_2.pdf) · [Analyse des menaces et conception](../docs/Cahier_conceptuel.pdf)

## Références

- [Recueil des besoins v2](../docs/recueil_des_besoins_version_2.pdf) — acteurs, exigences fonctionnelles et critères de sécurité.
- [Cahier des charges v2](../docs/cahier_des_charges_version_2.pdf) — périmètre, architecture cible et plan des itérations.
- [Cahier conceptuel](../docs/Cahier_conceptuel.pdf) — analyse STRIDE, frontières de confiance et conception des contrôles.
- [Annexe de sécurité](../docs/annexe_de_s%C3%A9curit%C3%A9.pdf) — paramètres du marquage, flux de données et cas de test.
- [Guide WildFly et démonstration C-I-D](../deploy/README.md) · [Procédure de production](../deploy/PROD.md) — topologie, certificats, commandes et recette.
- [Fiche d’attribution](../ATTRIBUTION.md) — contexte académique et état historique du socle de phase 3.
