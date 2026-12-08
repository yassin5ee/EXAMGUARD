# Déploiement WildFly — ExamGuard

Configuration et automatisation du service des deux API et des deux PWA depuis
WildFly 42 (Java 25). Aucun code Java ici.

Ce fichier explique **pourquoi** la configuration est ecrite comme elle l'est.
Le mode operatoire de mise en ligne — DNS, certificat public, renouvellement,
recette — est dans **[PROD.md](PROD.md)**, qui dit quoi taper et dans quel ordre.

## Topologie

Les quatre hôtes virtuels vivent sur **une seule instance WildFly**, derrière un
seul port 443. Undertow route sur l'en-tête `Host` via l'attribut `alias`.

| Hôte virtuel   | Dev                     | Prod                        | Contenu                    |
|----------------|-------------------------|-----------------------------|----------------------------|
| `default-host` | `examguard.local`       | `examguard.tr3m0x.me`       | PWA frontoffice (statique) |
| `admin-host`   | `admin.examguard.local` | `admin.examguard.tr3m0x.me` | PWA admin (statique)       |
| `api-host`     | `api.examguard.local`   | `api.examguard.tr3m0x.me`   | `api-1.0.war`              |
| `iam-host`     | `iam.examguard.local`   | `iam.examguard.tr3m0x.me`   | `iam-1.0.war`              |

Un seul certificat couvre les quatre noms. Attention : un joker
`*.examguard.tr3m0x.me` ne couvre **pas** `examguard.tr3m0x.me` lui-même — il faut
soit cinq SAN explicites, soit le joker plus le nom nu.

Construire le [frontoffice](../frontends/frontoffice/README.md) avant de lancer
la recette locale. Le répertoire statique de développement est
`frontends/frontoffice/dist`.

## Ordre d'exécution — non négociable

`10-default-host.cli` est le **seul** script qui *définit* les filtres partagés
(`hsts-header`, `http-to-https`, `cache-control`, `content-type-options`,
`api-no-store`, et les six en-têtes `Access-Control-*`). Les deux autres ne font
que s'y référer. Joués avant lui sur un WildFly neuf, ils échouent. Les préfixes
numériques encodent cette dépendance.

`30-add-api.cli` est joué **deux fois** : une fois avec `api-*.properties`, une
fois avec `iam-*.properties`. Un seul script, deux hôtes.

`40-tls.cli` est indépendant des trois autres — il ne touche ni aux hôtes ni aux
filtres — mais il est joué **en dernier** : le repointage du listener est la seule
opération qui change le comportement réseau du serveur.

## Utilisation

```bash
export JBOSS_HOME=/opt/wildfly

./deploy/bin/install-wildfly.sh                 # installe ou met à jour WildFly
./deploy/bin/make-dev-cert.sh                   # dev : certificat des 4 noms .local
./mvnw -B clean verify                          # produit api-1.0.war et iam-1.0.war
./deploy/bin/configure.sh dev                   # applique les 4 scripts .cli
./deploy/bin/deploy.sh dev                      # pousse les deux WAR
```

`make-dev-cert.sh` n'est à jouer qu'une fois par poste, et uniquement en
développement. Son pendant de production est `make-prod-keystore.sh`, qui
convertit le certificat public en PKCS12 et sert aussi de crochet de déploiement
à `certbot` ; il n'est jamais joué en développement. `configure.sh` refuse de
démarrer si le magasin de clés attendu est absent, avec le message qui indique
quoi lancer.

`configure.sh` et `deploy.sh` sont idempotents : le pipeline les rejoue.

### Démonstration C-I-D : émettre et vérifier un exemplaire

Sur une instance WildFly locale avec HTTPS, ajoutez `-Dexamguard.copies.demo.enabled=true`
aux options JVM au démarrage. Configurez trois comptes applicatifs de test dans le domaine
de sécurité de l'application (`add-user.sh -a` pour le domaine WildFly par défaut), avec les
rôles `ENSEIGNANT`, `RESPONSABLE_EXAMEN` et `AUDITEUR`. Les routes utilisent HTTP Basic
sur HTTPS. Les documents chiffrés et les clés de démonstration sont en mémoire : la limite
est de quatre exemplaires et un redéploiement les efface. Utilisez des PDF fictifs.

Dans Postman, choisissez **Body → binary** et l'en-tête `Content-Type: application/pdf`
pour les requêtes POST. Utilisez le nom de l'hôte API et le port HTTPS de votre instance.

1. Avec le compte enseignant, envoyez `POST /api/exam-copies?recipientId=amal` avec un PDF
   textuel de 1 à 50 pages et d'au plus 20 Mio. Remplacez `amal` par le nom du compte responsable.
   Le marquage nécessite au moins 192 positions inter-mots modifiables. Pour la démonstration,
   utilisez plusieurs pages de texte sélectionnable avec des lignes horizontales d'au moins
   six mots. Un document incompatible renvoie `422` avec le code `PDF_NOT_MARKABLE`.
   La réponse `201` fournit `copyId` et `downloadUrl`. En émettant le même sujet pour un autre
   responsable, vous obtenez un second PDF dont l'empreinte est différente.
2. Avec le compte responsable, ouvrez `downloadUrl` et enregistrez le PDF de la réponse.
   Un autre responsable doit recevoir `404` en utilisant la même URL.
3. Avec le compte auditeur, envoyez `POST /api/exam-copies/verify?copyId=<id>` avec le fichier
   téléchargé. Attendez `{"verdict":"VALID"}`. Soumettez ensuite une version modifiée du
   fichier avec le même identifiant et attendez `{"verdict":"HASH_MISMATCH"}`.
4. Pour examiner un PDF sans identifiant connu, envoyez `POST /api/exam-copies/identify`
   avec le compte auditeur. Un fichier identique à un exemplaire enregistré donne
   `EXACT_MATCH`. Si les octets diffèrent et que l'empreinte correspond à un seul exemplaire,
   la réponse donne `FINGERPRINT_HINT`. Pour tester ce cas, modifiez le titre dans les
   métadonnées du PDF et enregistrez une nouvelle version. Les deux résultats incluent
   le `copyId`. Un PDF non marqué, incompatible ou ambigu donne `INDETERMINATE`.

Le détecteur compare les espacements avec ceux du sujet original. Un indice par empreinte
peut orienter l'examen d'un PDF réenregistré dont la géométrie est préservée. Le filigrane
d'examen, le sceau avec manifeste, les fenêtres de distribution et l'authentification IAM
restent à implémenter.

### Variables d'environnement

| Variable         | Défaut                          | Rôle                           |
|------------------|---------------------------------|--------------------------------|
| `JBOSS_HOME`     | *(obligatoire)*                 | racine WildFly                 |
| `CONTROLLER`     | `remote+http://127.0.0.1:9990`  | contrôleur de gestion          |
| `EXAMGUARD_HOME` | racine du dépôt                 | dev seulement : chemin des PWA |
| `EXAMGUARD_TLS_PASSWORD` | *(aucun)*               | prod seulement : mot de passe du magasin PKCS12 |
| `HTTP_PORT` / `HTTPS_PORT` | `80` / `443`          | `install-wildfly.sh`, mode service : ports de l'unité systemd |

En production `EXAMGUARD_TLS_PASSWORD` est tiré une fois et rangé dans
`/etc/examguard/tls.env`, lisible par `root` seul ; `configure.sh` et le crochet
de renouvellement le lisent de là. Détail dans [PROD.md](PROD.md), étape 4.

### Pourquoi le contrôleur est en `http://127.0.0.1:9990`

Deux raisons distinctes, le port et l'hôte.

**Le port.** Sur un WildFly fraîchement installé, la seule interface de gestion
active est `management-http`, sur 9990. Le port 9993 existe comme
`socket-binding` nommé `management-https`, mais il n'est pas servi tant qu'un
`ssl-context` ne lui est pas associé. Viser 9993 avant ce durcissement échoue
donc sur connexion refusée (voir « Hors périmètre à ce stade »).

**L'hôte.** ES-CFG-02 impose que l'interface de gestion n'écoute que sur
`127.0.0.1` et que seul le port 443 soit exposé. Nous conservons l'écoute en
boucle locale et atteignons `jboss-cli` **depuis l'hôte**, ou au bout d'un tunnel
SSH. Le trafic de gestion ne quitte donc jamais la machine, ce qui rend le défaut
de TLS sur ce canal acceptable à titre transitoire.

`CONTROLLER` reste surchargeable :

```bash
CONTROLLER=remote+https://127.0.0.1:9993 ./deploy/bin/configure.sh prod
```

## TLS

`40-tls.cli` crée trois ressources Elytron — `examguardKS`, `examguardKM`,
`examguardSSC` — puis repointe le `https-listener` existant sur ce contexte.

**Les ressources livrées par défaut ne sont pas modifiées.** `applicationKS`,
`applicationKM` et `applicationSSC` restent en place, inutilisées : le retour
arrière est un seul `write-attribute` remettant `applicationSSC` sur le listener.

`examguardKM` ne porte **pas** `generate-self-signed-certificate-host`. Cet
attribut, que porte `applicationKM`, fabrique un certificat autosigné quand le
magasin est absent. Un repli silencieux vers un certificat non fiable est pire
qu'un échec visible : `examguardKS` est déclaré `required=true`, et le listener
refuse de démarrer sans magasin.

### TLS 1.3 uniquement

`protocols=["TLSv1.3"]`, sans TLS 1.2. TLS 1.3 a retiré les suites faibles — RC4,
CBC, renégociation, compression : restreindre la version **est** le durcissement
des suites, il n'y a pas de liste à curer. Les trois suites retenues sont les
seules que la version définit.

L'exigence se vérifie par la négative — une poignée de main en TLS 1.2 doit
échouer :

```bash
CA="$(mkcert -CAROOT)/rootCA.pem"
curl --cacert "$CA" --tlsv1.2 --tls-max 1.2 https://api.examguard.local:8443/api/health  # doit échouer
curl --cacert "$CA" --tlsv1.3            https://api.examguard.local:8443/api/health  # doit répondre
```

### Certificat de développement

`make-dev-cert.sh` produit un PKCS12 couvrant les quatre noms `*.examguard.local`,
signé par l'autorité locale de mkcert. Le mot de passe est `changeit`, valeur par
défaut de mkcert, inscrite en clair dans `tls-dev.properties` **en connaissance de
cause** : le magasin est régénéré localement par chaque développeur, n'est jamais
commis (`.gitignore` bloque `*.p12`) et ce mot de passe est public. L'écrire
franchement vaut mieux que simuler un secret.

`curl` ne connaît pas cette autorité ; il faut lui passer `--cacert`. Les
navigateurs la connaissent si `mkcert -install` a été joué.

### Certificat de production

Un seul certificat Let's Encrypt portant les quatre noms comme SAN, demandé en
ECDSA P-384. Le magasin PKCS12 est déposé sur l'hôte par
`make-prod-keystore.sh`, jamais par ce dépôt, et son mot de passe est lu dans
`EXAMGUARD_TLS_PASSWORD` au moment du rendu. Étape suivante du durcissement : un
`credential-store` Elytron (ES-CRY-03), pour que ce mot de passe ne transite plus
par l'environnement du processus.

`make-prod-keystore.sh` est appelé deux fois dans la vie du service : à la main
après la première émission, puis automatiquement par `certbot` à chaque
renouvellement, depuis `/etc/letsencrypt/renewal-hooks/deploy/`. Il préfère la
lignée que `certbot` lui désigne (`RENEWED_LINEAGE`) au chemin par défaut, pour
qu'un renouvellement portant sur un autre certificat du même hôte — le blog, par
exemple — ne réécrive pas celui d'ExamGuard. Il lit le nom du magasin dans
`tls-prod.properties`, le même fichier que `configure.sh`, afin que les deux ne
puissent pas diverger. L'écriture passe par un fichier temporaire du même
répertoire puis un `mv` : le serveur ne peut jamais lire un magasin à moitié
écrit.

Procédure complète, crochets compris : [PROD.md](PROD.md), étapes 4 et 5.

## Pièges du CLI WildFly — à ne pas défaire

Les scripts `.cli` de ce répertoire sont écrits d'une façon qui peut sembler
inutilement contournée. Chacun de ces choix répond à un comportement du CLI
**constaté par exécution** contre un WildFly 42.0.0.Final, non supposé. Les
reformuler « plus proprement » casse la configuration, le plus souvent en
silence.

| # | Piège | Conséquence et parade |
|---|-------|-----------------------|
| 1 | Le CLI dépouille **toutes** les contre-obliques d'un motif | Un motif écrit `(?:.+\.)?<domaine>(?::\d{1,5})?` arrive comme `(?:.+.)?<domaine>(?::d{1,5})?` : les points deviennent des jokers et le groupe de port ne reconnaît plus un port. D'où `[0-9]` et `[.]`, qui traversent le parseur intacts, et des points écrits `[.]` dans les `.properties`. |
| 2 | `--properties` n'est substitué que dans `resolve-expression` | `${ma.propriete}` écrit directement dans une opération (`:add(header-value="${ma.propriete}")`) part tel quel vers le serveur, qui échoue en `WFLYCTL0211: Cannot resolve expression`. Toute valeur issue d'un `.properties` passe donc par ``set x=`:resolve-expression(...)` ``. |
| 3 | `$maVariable` n'est pas substituée entre guillemets | D'où le motif `set escaped=\"$corsRegex\"` — la variable **contient** ses guillemets — puis un usage **sans** guillemets : `predicate=$escaped`. |
| 4 | `response-header` n'interprète pas les attributs d'échange | Un `header-value="%{i,Origin}"` renvoie la chaîne littérale. Comme `*` est par ailleurs refusé par les navigateurs dès que `Allow-Credentials` vaut `true`, **aucune valeur statique ne convient** pour `Access-Control-Allow-Origin` : l'en-tête passe par un `expression-filter` portant `set(attribute='%{o,Access-Control-Allow-Origin}', value=%{i,Origin})`, gardé par le même prédicat que les cinq autres. |
| 5 | `set` n'est pas admis dans un `batch` | C'est une commande locale du CLI, pas une opération de gestion. Tous les `set` restent en tête de fichier, hors du lot. |
| 6 | `echo` ne développe pas les variables | `$hostKey` est imprimé tel quel, guillemets compris, et un `>` non protégé provoque une erreur de syntaxe aesh. Aucun `echo` dans les `.cli` : c'est `configure.sh` qui rend compte de l'avancement. |
| 7 | `add` échoue en `Duplicate resource` au second passage | Le pipeline rejoue ces scripts. Chaque création est donc gardée par `if (outcome != success) of ...:read-resource`, avec une branche `else` qui remet à jour ce qui dépend de l'environnement via `write-attribute`, naturellement idempotent. |
| 8 | `protocols=["TLSv1.3"]` seul ne suffit pas | Elytron porte **deux** listes de suites : `cipher-suite-filter` ne vaut que pour TLS 1.2 et antérieurs, `cipher-suite-names` pour TLS 1.3 — et cette seconde liste est **vide par défaut**. Avec TLS 1.3 seul et `cipher-suite-names` non défini, aucune suite n'est négociable : le serveur ferme la connexion **sans écrire un octet ni journaliser quoi que ce soit**. Symptôme : `openssl` affiche `read 0 bytes and written 1568 bytes`, et rien dans `server.log`. D'où `cipher-suite-names` explicitement posé dans `40-tls.cli`. |

Le piège n° 1 mérite d'être souligné : ses effets sont **invisibles en
production** et **bloquants en développement**. Une origine sans port
(`https://examguard.tr3m0x.me`, port 443 implicite) satisfait un motif même
dégradé ; une origine avec port explicite
(`https://api.examguard.local:8443`, cas du poste de développement) est rejetée,
et aucun en-tête CORS n'est alors renvoyé.

### Choix de configuration

- `Access-Control-Max-Age` à 600 s : à une seconde, presque chaque requête serait
  précédée de son préflight.
- HSTS avec `max-age` et `includeSubDomains`, mais **sans** `preload` : une
  soumission à hstspreload.org engagerait tout le domaine parent, hors périmètre
  du projet.
- `api-no-store` (`Cache-Control: no-store`) sur les hôtes applicatifs, exigé par
  ES-CFG-01 pour les réponses d'API sensibles. Le filtre
  `cache-control` de l'hôte par défaut vaut `private,no-cache`, ce qui autorise
  encore la mise en cache : il ne convient pas pour l'API.

## Validation

Résultats obtenus sur WildFly 42.0.0.Final, Java 25, configuration vierge :

- `configure.sh dev` joué deux fois de suite : aucune erreur, aucun
  `Duplicate resource`, et le second passage ne déclenche pas de
  `reload-required` (rien n'a changé) — idempotence vérifiée.
- `deploy.sh dev` : `api-1.0.war` et `iam-1.0.war` en statut `OK`.
- 19 assertions HTTP passées : routage des quatre hôtes virtuels, cloisonnement
  (`/api/health` → 404 sur `iam-host` et réciproquement), repli SPA, en-têtes
  `Cache-Control` et `X-Content-Type-Options`, et contrôle d'origine CORS —
  trois origines légitimes acceptées (dont une avec port), cinq rejetées
  (`examguard-local`, `examguardXlocal`, `evil.com`,
  `examguard.local.evil.com`, `http://examguard.local`).
- 16 assertions TLS passées, l'ensemble rejoué **au-dessus de TLS 1.3** :
  routage des quatre hôtes, cloisonnement, repli SPA, CORS (origine légitime
  reflétée, sosie `examguard-local` rejeté), plus les contrôles propres au
  transport — TLS 1.2 refusé, TLS 1.3 accepté, ALPN négociant `h2`, suite
  `TLS_AES_256_GCM_SHA384`, chaîne vérifiée (`ssl_verify_result = 0`), SAN
  couvrant exactement les quatre noms, et **absence** de HSTS sur `:8443`.

Cette dernière assertion est volontairement une absence : elle teste la décision
prise ci-dessous plutôt que de la laisser à l'état de commentaire.

- Analyse `testssl.sh` 3.2.5 (implémentation du *SSL Server Rating Guide* de SSL
  Labs) contre `api.examguard.local:8443`, autorité mkcert fournie via
  `--add-ca` : **note A+, score 97** — Protocol Support 100, Key Exchange 90,
  Cipher Strength 100. SSLv2, SSLv3, TLS 1.0, 1.1 et 1.2 non proposés ; ALPN
  négociant `h2` ; aucune vulnérabilité détectée sur les dix-sept testées
  (Heartbleed, ROBOT, CRIME, BREACH, POODLE, SWEET32, FREAK, DROWN, LOGJAM,
  BEAST, LUCKY13, RC4, renégociation, etc.), la plupart sans objet du fait de
  TLS 1.3 seul.

  Key Exchange reste à 90 parce que le barème SSL Labs note cette rubrique sur
  la **plus faible** des deux clés en jeu — celle du certificat et celle de
  l'échange éphémère. Ici c'est le RSA 2048 de mkcert. Le certificat de
  production, demandé en ECDSA P-384, écarte ce facteur, mais la JVM propose
  `x25519` en premier pour l'échange, ce qui compte comme l'équivalent d'une clé
  de 3072 bits et maintient la rubrique à 90. **A+ avec Key Exchange à 90 est
  donc le résultat attendu en production aussi**, et non un reliquat de
  développement : forcer P-384 pour l'échange éphémère gagnerait dix points sur
  une sous-note au prix de l'interopérabilité. Trois signalements de
  l'analyse sont, eux, de vrais artefacts du développement et disparaissent en
  production :
  validité de 822 jours (mkcert), absence de CRL et d'URI OCSP (mkcert n'en pose
  pas), et enregistrement CAA introuvable (`examguard.local` n'a pas de zone DNS).

  Commande :

  ```bash
  CAROOT="$(mkcert -CAROOT)"
  docker run --rm --network host --add-host api.examguard.local:127.0.0.1 \
    -v "$CAROOT":/ca:ro \
    drwetter/testssl.sh@sha256:4d416222ad11e88e16c715e99ebb159a8f535e2f052dd722099e0a3955202e82 \
    --quiet --color 0 --add-ca /ca/rootCA.pem api.examguard.local:8443
  ```

- `make-prod-keystore.sh` vérifié contre une fausse lignée `certbot` (certificat
  ECDSA P-384 portant les quatre SAN) : magasin produit en mode `600` avec une
  unique entrée `PrivateKeyEntry`, **relue sans réserve par le `keytool` de
  Java 25** — ce qui confirme qu'aucun `-legacy` n'est nécessaire côté OpenSSL 3.
  `RENEWED_LINEAGE` l'emporte bien sur le chemin par défaut, l'absence de lignée
  échoue avec un message utile, et un second passage est sans effet de bord.
  Le reste de la chaîne de production — émission ACME, crochets, ports 80/443 —
  ne peut être vérifié que sur le VPS ; la recette est écrite dans
  [PROD.md](PROD.md), étape 7.

### Observation : le repli SPA renvoie 404

Le filtre `error-page` d'Undertow sert bien `index.html`, mais **conserve le code
404**. Pour une PWA le comportement reste fonctionnel — l'application démarre et
lit `location.pathname` — mais un lien profond répond 404. Corriger cela
demanderait un `rewrite` plutôt qu'un `error-page` ; la question est ouverte et
ne relève pas du transport.

## Décision prise : ports du prédicat

Les prédicats des filtres `hsts-header` et `http-to-https` sont littéraux :
`equals(%p,443)` et `equals(%p,80)`. Or `standalone.xml` écoute par défaut sur
**8080 et 8443**. En développement ces deux filtres ne se déclenchent donc jamais.

**Décision : les prédicats restent tels quels, et HSTS n'est délibérément pas
émis en développement.**

HSTS lie un *hôte*, pas un port. L'émettre depuis `:8443` avec
`includeSubDomains` épinglerait `examguard.local` et tous ses sous-domaines en
HTTPS pour deux ans dans le navigateur du développeur — rendant
`http://examguard.local:8080` injoignable, sans possibilité de passer outre, et
effaçable seulement via `chrome://net-internals/#hsts`. Le coût dépasse le
bénéfice de rendre un en-tête visible localement.

Une seconde raison, indépendante : le filtre `http-to-https` est un `rewrite` de
cible `https://%v%U`, **sans port**. Élargi à 8080, il renverrait le navigateur
vers `https://examguard.local/` — port 443, sur lequel rien n'écoute en
développement. La redirection ne serait pas seulement inutile, elle serait
cassée.

En production le serveur écoute réellement sur 80 et 443, et les deux prédicats
se déclenchent sans modification. C'est l'unité systemd écrite par
`install-wildfly.sh` qui le permet : elle surcharge `jboss.http.port` et
`jboss.https.port`, et accorde au processus la capacité `CAP_NET_BIND_SERVICE`,
sans laquelle un compte non privilégié ne peut pas ouvrir un port inférieur
à 1024.

**Corollaire à ne pas manquer : ces prédicats interdisent la redirection DNAT.**
Laisser le serveur sur 8080/8443 et rediriger 80 → 8080 et 443 → 8443 par
`iptables` est la solution réflexe, et elle casse les deux filtres en silence.
`%p` est le port *local* du socket accepté, que le DNAT a déjà réécrit : Undertow
voit 8443, aucun des deux prédicats ne s'évalue vrai, et le serveur ne renvoie ni
HSTS ni redirection — sans qu'aucun journal ne le signale. Le mode opératoire
revient sur ce point : [PROD.md](PROD.md), étape 3.

L'assertion d'**absence** de HSTS en dev (voir « Validation ») garde la décision
testée du côté développement.

## Hors périmètre à ce stade

Exigences réelles, non couvertes par les quatre scripts, à ajouter avec le socle
C-I-D :

- `Content-Security-Policy` (ES-INT-04)
- `max-post-size` et `read-timeout` sur l'`https-listener` (ES-DSP-02)
- suppression des en-têtes `Server` et `X-Powered-By` (ES-ERR-01)
- retrait des applications par défaut (ES-CFG-02)
- source de données PostgreSQL en `sslmode=verify-full` (ES-CRY-01)
- `credential-store` Elytron (ES-CRY-03)
- `ssl-context` sur l'interface de gestion, puis bascule sur 9993
- `ManagedExecutorService` à file et pool bornés (ES-DSP-02)

## Couplage à ne pas rompre

`add-api.cli` résout le module web par défaut comme
`${api.name}-${api.version}.war`. Les `<finalName>` des modules Maven
`examguard-api` et `examguard-iam` sont alignés sur ces valeurs. **Modifier
`api.name` ou `api.version` dans un `.properties` sans modifier le `pom.xml`
correspondant casse le déploiement**, et réciproquement.
