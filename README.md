# ExamGuard

Plateforme de **distribution, de protection et de traçabilité des sujets d'examen
numériques**. Un sujet est chiffré au dépôt, marqué d'une empreinte propre à chaque
destinataire, et distribué sous jeton. Si une copie fuite, l'empreinte dit laquelle.

Projet de sécurité applicative — SUP'COM, trinôme 4.
Jakarta EE 11 · WildFly 42 · Java 25 · PostgreSQL 18.

---

## Ce que fait le système

| | |
|---|---|
| **Confidentialité** | chaque exemplaire est chiffré en AES-256-GCM sous une clé propre, l'identifiant de l'exemplaire servant de données authentifiées additionnelles |
| **Intégrité** | SHA-256 de l'exemplaire, scellé par une signature Ed25519 sur une preuve JSON canonique |
| **Traçabilité** | une empreinte de 64 bits dissimulée dans la géométrie du PDF, par décalages de mots de 0,40 pt |
| **Identité** | jetons PASETO v4.public (Ed25519), mots de passe pré-hachés SHA3-224 côté client puis Argon2id côté serveur |
| **Transport** | TLS 1.3 exclusivement, HSTS, quatre hôtes virtuels cloisonnés — **note A+ (97) au barème SSL Labs** |

---

## Architecture

Réacteur Maven à six modules. Les dépendances ne vont que vers le bas : le moteur de
dissimulation ne connaît pas REST, le domaine ne connaît aucun moteur.

```
examguard-domain      Roles, TenantId, TokenClaims,         invariants métier
                      TokenPurpose
examguard-crypto      PasetoV4Public, Argon2idHasher, Pkce,  primitives
                      ClientPasswordHash, Ed25519Keys, Nonces
examguard-marking     PdfFingerprint, FingerprintCode,       dissimulation
                      PdfWordLayout, PdfPageText, PdfTextShow
examguard-iam         AuthorizeResource, TokenResource,      → iam-1.0.war
                      AuthorizationCode, ReplayGuard,
                      TokenIssuer, PropertiesClientRegistry,
                      PropertiesUserRepository, LoginPage
examguard-api         ExamCopyResource, ExamCopyStore,       → api-1.0.war
                      AccessDecision + 2 filtres,
                      RequestTenant
examguard-arch-tests  SecurityAnnotationRules               barrière de construction
```

Deux applications déployées sur **une seule instance WildFly**, derrière un seul
port 443. Undertow route sur l'en-tête `Host`.

| Hôte virtuel | Production | Contenu |
|---|---|---|
| `default-host` | `examguard.tr3m0x.me` | PWA frontoffice |
| `admin-host` | `admin.examguard.tr3m0x.me` | PWA administration |
| `api-host` | `api.examguard.tr3m0x.me` | `api-1.0.war` |
| `iam-host` | `iam.examguard.tr3m0x.me` | `iam-1.0.war` |

---

## Multi-établissement

Une instance sert plusieurs établissements. Le cloisonnement passe par **le pied du
jeton PASETO**, pas par une comparaison de champ :

```
  /api/t/supcom/exam-copies/{id}/download
            │
            └─ segment de chemin → pied attendu « eg.access.v1:supcom »
                                              │
  Authorization: Bearer v4.public.<charge>.<pied>
                                              │
                           comparaison en temps constant AVANT toute lecture
```

Une seule clé Ed25519 signe pour tous les établissements. Ce qui sépare les jetons,
c'est leur pied — `eg.access.v1:supcom` contre `eg.access.v1:enit` — et comme le pied
entre dans la Pre-Authentication Encoding, il entre dans la signature : il n'est pas
plus modifiable que la charge utile.

**Pourquoi le locataire vient du chemin et non du jeton.** C'est contre-intuitif — le
jeton est signé, le chemin ne l'est pas. Mais le chemin sert à construire le *pied
attendu*. Si l'appelant annonce un établissement qui n'est pas celui pour lequel son
jeton a été émis, la vérification de signature échoue. Le chemin n'a donc pas besoin
d'être digne de confiance, il a besoin d'être **déclaré**. Lire le locataire *dans* le
jeton aurait l'effet inverse : plus rien à confronter, et l'isolation redeviendrait une
comparaison de champ qu'il faut penser à écrire partout.

| Où | Comment le locataire est obtenu | Pourquoi |
|---|---|---|
| `/oauth/authorize` | l'enregistrement du `client_id` | aucun paramètre que le navigateur contrôle ne le change |
| `/oauth/token` | l'enregistrement du `client_id` | idem, et `client_id` est obligatoire sur les deux grants |
| `/api/t/{tenant}/…` | le segment de chemin | déclaré par l'appelant, puis confronté au pied signé |

**Le compilateur fait respecter le cloisonnement.** Il n'existe aucune variante sans
locataire de `UserRepository.findByUsername`, de `TokenIssuer.sign*`/`verify*`, de
`TokenPurpose.footer` ni des quatre opérations d'`ExamCopyStore`. Le magasin est indexé
par un `CopyKey(TenantId, UUID)` : une requête qui ne nomme pas son établissement **ne
compile pas**. Ce n'est pas une discipline de relecture, c'est une erreur de
compilation.

**Ce que cela a corrigé.** Avant le cloisonnement, deux méthodes du magasin étaient
aveugles à l'appelant : `verify` ne recevait aucune identité, et `identify` parcourait
*tout* le magasin. Un auditeur pouvait soumettre un document fuité et apprendre qu'il
s'agissait de l'exemplaire d'un autre établissement. Pour une plateforme dont l'objet
même est de tracer les fuites de sujets, c'était la fuite.

**Défense en profondeur sur le marquage.** La clé de marquage est dérivée par
établissement (HKDF-SHA256, étiquette `ExamGuard/marking/tenant/v1`). Même si un code
d'empreinte fuitait, il ne vaut rien ailleurs — la clé qui l'a produit n'y est pas la
même. `FingerprintCode` est inchangé, donc ses vecteurs d'essai recalculés
indépendamment en Python restent valables tels quels.

**Un même identifiant dans deux établissements désigne deux personnes.** `supcom/alice`
et `enit/alice` sont deux comptes, deux empreintes, deux jeux de droits.

---

## La chaîne d'identité

Le flot est celui d'**OAuth 2.1 — code d'autorisation avec PKCE**. Le mot de passe
n'est jamais saisi dans la PWA : elle redirige vers l'IAM, et ne reçoit qu'un code.

```
  PWA (client public)              iam-1.0.war                    api-1.0.war
  ───────────────────              ───────────                    ───────────
  verifier = 32 octets d'aléa
  challenge = S256(verifier)
         │
         │  ① redirection navigateur
         │  GET /iam/oauth/authorize
         │     ?client_id&redirect_uri&state
         │     &code_challenge&code_challenge_method=S256
         └──────────────────────────────►
                                  formulaire de connexion
                                  servi par l'IAM, sans script
                                         │
                                  ② POST username + password
                                  SHA3-224 puis Argon2id.verify
                                  64 Mio · 3 passes · 4 voies
                                         │
                                  ③ code = PASETO v4.public
                                     pied « eg.code.v1:<tenant> », 60 s
                                     lié à client_id, redirect_uri,
                                     challenge, jti
         ◄──────────────────────────────┘
         │  302 redirect_uri?code=…&state=…
         │
         │  ④ POST /iam/oauth/token
         │     grant_type=authorization_code
         │     code + code_verifier + client_id + redirect_uri
         └──────────────────────────────►
                                  7 contrôles (voir plus bas)
                                         │
                                  ⑤ access_token  « eg.access.v1:<tenant> », 15 min
                                     refresh_token « eg.refresh.v1:<tenant> », 8 h
         ◄──────────────────────────────┘
  Authorization: Bearer v4.public.…
         └──────────────────────────────────────────────────────────►
                                                          ⑥ pied eg.access.v1:<tenant>
                                                          signature Ed25519
                                                          iss · aud · exp
                                                          @RolesAllowed
```

**Les sept contrôles de l'échange** (`/oauth/token`), chacun indispensable :

| # | Contrôle | Ce qu'il empêche |
|---|---|---|
| 1 | pied `eg.code.v1:<tenant>` | qu'un jeton d'accès ou de rafraîchissement serve de code, **et qu'un code d'un autre établissement soit échangé ici** |
| 2 | signature Ed25519 | un code fabriqué ou retouché |
| 3 | expiration (60 s) | le rejeu tardif d'un code intercepté |
| 4 | `client_id` | qu'un autre client enregistré échange le code |
| 5 | `redirect_uri` | le détournement vers une URI non enregistrée |
| 6 | PKCE `S256` | qu'un code intercepté sans le vérifieur serve à quoi que ce soit |
| 7 | unicité du `jti` | qu'un code serve deux fois |

Tout échec renvoie le même `invalid_grant`, sans dire lequel des sept a échoué.

**Les décisions, et leurs raisons.**

**Code d'autorisation plutôt qu'envoi direct des identifiants.** C'est le changement le
plus structurant, et il a une raison précise. Avec un simple `POST /login`, chaque PWA
collecte elle-même le mot de passe : une faille dans l'une d'elles — un XSS, une
dépendance compromise — atteint directement des identifiants. Avec le code
d'autorisation, le mot de passe n'est saisi que sur l'origine de l'IAM, qui sert sa
propre page sans aucun script ; les PWA ne voient jamais qu'un code, déjà lié à un défi
PKCE qu'elles seules peuvent satisfaire. À noter : la forme précédente — poster le mot
de passe contre un jeton — était celle du grant *Resource Owner Password Credentials*,
que **OAuth 2.1 retire explicitement**. Elle est désormais refusée comme tout grant
inconnu.

**Octroi sans état.** Le code d'autorisation n'est pas un identifiant opaque pointant une
ligne de table : il **est** un PASETO signé qui transporte le sujet, le rôle, le client,
l'URI de redirection et le défi PKCE. `/authorize` n'écrit rien, et `/token` ne lit
aucun stockage pour décider. Conséquences concrètes : un redémarrage n'invalide aucun
code en vol, et une seconde instance peut honorer un échange dont elle n'a pas vu
l'autorisation. L'autorité de la décision est dans la signature, pas dans le stockage.

**PKCE `S256` obligatoire, `plain` refusé.** Les deux PWA sont des clients publics : tout
secret qu'on y placerait serait extractible du JavaScript livré. PKCE joue le rôle du
secret client, mais par transaction. `plain`, où le défi *est* le vérifieur, est retiré
par OAuth 2.1 et refusé ici **même quand un client le demande** — un client ne négocie
pas à la baisse la sécurité du serveur.

**Séparation des trois sortes de jetons par le pied PASETO.** Une seule clé Ed25519
signe les codes, les jetons d'accès et les jetons de rafraîchissement. Sans séparation
ils seraient interchangeables, et un code d'autorisation — qui porte déjà un sujet et un
rôle valides — ouvrirait l'API en contournant tout l'échange PKCE. Le pied
(`eg.code.v1`, `eg.access.v1`, `eg.refresh.v1`) entre dans la signature et est comparé en
temps constant **avant** qu'une seule revendication ne soit lue.

**PASETO plutôt que JWT.** Un JWT porte son algorithme dans son en-tête, et c'est de là
que viennent ses deux familles d'attaques : `alg:none` et la confusion RS256/HS256.
PASETO fixe l'algorithme dans la version — `v4.public` veut dire Ed25519, un point.
Il n'y a pas de champ à négocier, donc rien à confondre.

**`v4.public` plutôt que `v4.local`.** Le jeton est signé, pas chiffré. L'API le vérifie
avec la seule clé publique : elle ne détient aucun secret partagé, et ne peut donc pas
fabriquer de jetons. Un secret symétrique le lui aurait permis, ce que la séparation des
rôles interdit.

**Pré-hachage client SHA3-224.** Soyons précis, la question est attendue : cette étape ne
renforce **pas** la résistance au cassage — l'empreinte transmise devient le secret
effectif. Son intérêt est ailleurs, et il est réel : le mot de passe en clair n'existe
nulle part côté serveur. Ni en mémoire, ni dans un journal, ni dans un vidage mémoire.
Comme les utilisateurs réutilisent leurs mots de passe, une fuite côté serveur n'expose
pas leurs autres comptes. C'est du confinement, pas de la robustesse — la robustesse,
c'est Argon2id qui l'apporte, et elle reste indispensable.

---

## Contrôle d'accès : deux barrières indépendantes

Un seul rôle par compte (ES-AUZ-03, séparation des pouvoirs). `ADMINISTRATEUR` gère les
comptes et **n'a accès ni aux sujets ni à l'investigation**.

| Route | Rôle |
|---|---|
| `POST /api/t/{tenant}/exam-copies` | `ENSEIGNANT` |
| `GET /api/t/{tenant}/exam-copies/{id}/download` | `RESPONSABLE_EXAMEN` |
| `POST /api/t/{tenant}/exam-copies/verify` | `AUDITEUR` |
| `POST /api/t/{tenant}/exam-copies/identify` | `AUDITEUR` |
| `POST /api/t/{tenant}/exam-copies/verify-seal` | `AUDITEUR` · PDF ou sceau PNG avec `sessionId`, distribution persistante |
| `POST /api/t/{tenant}/exam-copies/identify-exam` | `AUDITEUR` · PDF ou bandeau PNG/JPEG recadré, distribution persistante |
| `GET`/`POST /iam/oauth/authorize` | `@PermitAll`, assumé — on ne peut pas exiger un jeton pour en obtenir un |
| `POST /iam/oauth/token` | `@PermitAll`, assumé — protégé par PKCE, non par un rôle |
| `GET /iam/oauth/paseto-key`, métadonnées | `@PermitAll`, assumé — une clé publique est faite pour être publiée |
| `GET /api/health` | `@PermitAll`, assumé |

**À la construction**, une règle ArchUnit fait échouer le build si une méthode de
ressource Jakarta REST ne porte pas `@RolesAllowed`, `@DenyAll` ou `@PermitAll` **sur la
méthode elle-même**. Lecture volontairement plus stricte que Jakarta EE, qui admettrait
l'héritage depuis la classe : le scénario à attraper est précisément la méthode ajoutée
dans une classe déjà annotée, dont personne n'a relu la protection.

**À l'exécution**, `AccessDecision` applique la même règle, et **refuse par défaut** :
une méthode sans annotation est fermée. C'est une fonction pure, testée hors conteneur
contre les vraies annotations des vraies ressources.

Pourquoi ne pas s'en remettre au conteneur ? Parce que son application dépend de trois
conditions extérieures au code — un paramètre de déploiement, un domaine de sécurité
associé, un `web.xml` cohérent — dont aucune n'échoue bruyamment. Si l'une manque, les
annotations deviennent de la décoration et les routes s'ouvrent, en silence.

**Anti-IDOR et anti-BOLA.** Le rôle dit *quoi*, l'établissement dit *où*, et le
destinataire dit *à qui* — trois questions distinctes, trois contrôles distincts. Un
`RESPONSABLE_EXAMEN` a son rôle partout, mais son jeton ne vaut que dans son propre
établissement, et il ne télécharge que les exemplaires qui lui sont adressés.

`GET /t/{tenant}/exam-copies/{id}/download` prend le destinataire dans
`SecurityContext.getUserPrincipal()`, jamais dans un paramètre, et répond identiquement
pour « inexistant » et « pas à vous » — un code distinct serait un oracle d'existence.

---

## Démarrage

```bash
export JBOSS_HOME=/opt/wildfly

./deploy/bin/install-wildfly.sh              # WildFly 42, SHA-256 épinglé
./deploy/bin/make-dev-cert.sh                # certificat mkcert des 4 noms .local
./mvnw -B clean verify                       # construit, teste, applique ArchUnit
./deploy/bin/configure.sh dev                # 4 scripts jboss-cli, idempotents
./deploy/bin/deploy.sh dev                   # pousse les deux WAR
```

### Créer un compte et une clé de signature

Aucun compte n'est livré dans le dépôt, et il n'y a pas de valeur par défaut : sans
configuration l'annuaire est vide et toute connexion échoue. Un jeu de comptes de
démonstration commis serait devenu, le jour du déploiement, un jeu de comptes de
production.

Chaque entrée est qualifiée par son établissement, et aucune ne peut s'en passer :

```properties
# /etc/examguard/examguard-users.properties
# <locataire>/<identifiant> = <ROLE>:<empreinte Argon2id PHC>
supcom/alice = ENSEIGNANT:$argon2id$v=19$m=65536,t=3,p=4$...
enit/alice   = AUDITEUR:$argon2id$v=19$m=65536,t=3,p=4$...
```

Les deux lignes sont **deux comptes distincts**. Une entrée sans locataire est refusée,
jamais rattachée à un établissement par défaut : un défaut ici signifierait qu'une faute
de frappe place silencieusement un compte chez le mauvais établissement.

```bash
CP="backend/examguard-iam/target/classes:backend/examguard-crypto/target/classes:\
backend/examguard-domain/target/classes:$(ls ~/.m2/repository/org/bouncycastle/bcprov-jdk18on/*/bcprov-jdk18on-*.jar | head -1)"

# une paire de clés Ed25519 : clé privée pour l'IAM, clé publique pour l'API
java -cp "$CP" tn.supcom.examguard.iam.tool.HashPassword --signing-key

# une ligne d'annuaire : <locataire> <identifiant> <ROLE>
# (mot de passe lu sans écho, jamais en argument)
java -cp "$CP" tn.supcom.examguard.iam.tool.HashPassword supcom alice ENSEIGNANT \
  >> examguard-users.properties
```

### Enregistrer les clients OAuth

Même principe que l'annuaire : **aucun client n'est livré dans le dépôt**. Sans
configuration le registre est vide et aucune autorisation n'aboutit. Un client de
démonstration commis serait devenu un client de production, avec une `redirect_uri` que
personne n'a relue.

```properties
# /etc/examguard/examguard-clients.properties
# <client_id> = <locataire> <redirect_uri> [<redirect_uri> ...]
frontoffice-supcom = supcom https://examguard.tr3m0x.me/callback
admin-supcom       = supcom https://admin.examguard.tr3m0x.me/callback
frontoffice-enit   = enit   https://enit.examguard.tr3m0x.me/callback
```

**Le locataire est le premier champ, et il est obligatoire.** C'est lui qui détermine
l'établissement de toute la transaction OAuth — et comme il vient de l'enregistrement du
client, aucun paramètre que le navigateur contrôle ne peut le changer. Un paramètre
`tenant` que l'appelant choisirait serait exactement le contraire : une invitation à
s'authentifier contre l'annuaire d'un autre établissement.

Les URI sont comparées **caractère par caractère** — OAuth 2.1 retire la correspondance
par préfixe d'OAuth 2.0, parce qu'elle laissait passer
`…/callback.attaquant.test`, `…/callback/../../ailleurs` et
`…/callback?next=//attaquant.test`. Aucun joker, aucune tolérance sur la barre finale :
une URI s'enregistre telle qu'elle sera employée. `http` est refusé sauf sur la boucle
locale.

Puis au démarrage de WildFly :

```
-Dexamguard.iam.users=/etc/examguard/examguard-users.properties
-Dexamguard.iam.clients=/etc/examguard/examguard-clients.properties
-Dexamguard.iam.signing-key=<PKCS#8 base64>
-Dexamguard.iam.public-key=<clé publique base64url>
```

La clé privée n'est à poser que sur l'IAM, la publique que sur l'API. Sans
`examguard.iam.public-key`, l'API **refuse tous les jetons** : un défaut de
configuration se traduit par un refus de service, jamais par une acceptation.

### Parcourir le flot à la main

```bash
CA="$(mkcert -CAROOT)/rootCA.pem"
IAM=https://iam.examguard.local:8443/iam/oauth
REDIRECT=https://examguard.local:8443/callback
TENANT=supcom

# ① PKCE : le vérifieur reste ici, seul son condensé part vers le serveur
VERIFIER=$(openssl rand 32 | basenc --base64url | tr -d '=')
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary \
  | basenc --base64url | tr -d '=')

# ② l'IAM sert son propre formulaire — le mot de passe n'est tapé que sur son origine
#    (-D : on garde les en-têtes pour lire le Location de la redirection)
CODE=$(curl -sS --cacert "$CA" -D - -o /dev/null \
  --data-urlencode 'response_type=code' \
  --data-urlencode "client_id=frontoffice-$TENANT" \
  --data-urlencode "redirect_uri=$REDIRECT" \
  --data-urlencode 'state=xyz' \
  --data-urlencode "code_challenge=$CHALLENGE" \
  --data-urlencode 'code_challenge_method=S256' \
  --data-urlencode 'username=alice' \
  --data-urlencode 'password=mot-de-passe' \
  "$IAM/authorize" | sed -n 's/^[Ll]ocation:.*[?&]code=\([^&]*\).*/\1/p')

# ③ l'échange : le code seul ne suffit pas, il faut le vérifieur
TOKEN=$(curl -sS --cacert "$CA" "$IAM/token" \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "client_id=frontoffice-$TENANT" \
  --data-urlencode "redirect_uri=$REDIRECT" \
  --data-urlencode "code_verifier=$VERIFIER" | jq -r .access_token)

# ④ l'API vérifie le jeton — le chemin déclare l'établissement
API=https://api.examguard.local:8443/api
curl -sS --cacert "$CA" -H "Authorization: Bearer $TOKEN" \
  "$API/t/$TENANT/exam-copies/identify" --data-binary @sujet.pdf \
  -H 'Content-Type: application/pdf'

# ⑤ le même jeton sur un AUTRE établissement : 401, le pied ne concorde pas
curl -sS -o /dev/null -w '%{http_code}\n' --cacert "$CA" \
  -H "Authorization: Bearer $TOKEN" \
  "$API/t/enit/exam-copies/identify" --data-binary @sujet.pdf \
  -H 'Content-Type: application/pdf'

# et le rejeu du même code est refusé — invalid_grant
curl -sS --cacert "$CA" "$IAM/token" \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "client_id=frontoffice-$TENANT" \
  --data-urlencode "redirect_uri=$REDIRECT" \
  --data-urlencode "code_verifier=$VERIFIER" | jq -r .error
```

La clé publique à déclarer dans `examguard.iam.public-key` se lit directement :

```bash
curl -sS --cacert "$CA" "$IAM/paseto-key" | jq -r .public_key
```

---

## Vérification

```
134 tests, 0 échec     ./mvnw -B clean verify
```

| Module | Ce que les tests établissent |
|---|---|
| `crypto` | vecteur SHA3-224 du NIST ; Argon2id conforme RFC 9106 §4, sel aléatoire, paramètres relus dans l'empreinte, coût du calcul factice égal au réel ; PASETO — les 64 bits de charge utile altérés un à un sont tous refusés, `v4.local`/`v2.public`/casse modifiée refusés, encodage non canonique refusé, confusion charge utile/pied impossible ; PKCE — vecteur d'essai de la RFC 7636 annexe B, `plain` refusé même demandé, casse de la méthode non négociable, bornes 43–128 de la RFC, alphabet non réservé |
| `domain` | aller-retour des revendications, rôle inconnu refusé, expiration, tolérance d'horloge de 30 s, destinataire et émetteur vérifiés ; `TenantId` — `../`, `/`, `%2f`, `:`, octet nul et saut de ligne tous refusés, bornes de longueur, pied sans locataire impossible à construire, les 3 objectifs restent distincts dans un établissement |
| `marking` | trois vecteurs calculés **indépendamment en Python** (`hmac`, `binascii.crc_hqx`) ; CRC attrapant chacune des 64 corruptions d'un bit ; 1000 distributions, 1000 identifiants distincts ; empreinte retrouvée après mise à l'échelle et translation de la page |
| `api` | matrice complète des droits contre les vraies annotations ; `ADMINISTRATEUR` refusé sur les quatre routes métier ; méthode sans annotation fermée ; `@RolesAllowed({})` n'autorise personne ; annotation de classe ignorée ; jeton d'un autre signataire, expiré, pour un autre destinataire, altéré — tous refusés ; sans clé, tout refusé ; **confusion de jetons** — code d'autorisation, jeton de rafraîchissement et jeton sans pied tous refusés à l'API ; **cloisonnement** — un jeton valide d'un établissement refusé sur un autre, pour les quatre rôles, `ADMINISTRATEUR` compris ; sans locataire, tout refusé ; le magasin refuse de vérifier, télécharger ou identifier l'exemplaire d'un autre établissement, y compris par le chemin d'empreinte géométrique ; deux établissements distribuant le même sujet produisent des exemplaires distincts |
| `iam` | parcours complet mot de passe → SHA3-224 → Argon2id → code → échange PKCE → jeton d'accès ; **les sept contrôles mis en échec un à un** ; octroi sans état — une instance qui n'a jamais vu l'autorisation honore le code ; code altéré d'un bit refusé ; rejeu refusé, y compris sous 32 échanges concurrents où **un seul** aboutit ; comparaison exacte des `redirect_uri` (préfixe, remontée de chemin, barre finale, `http` — tous refusés) ; XSS réfléchi dans le formulaire de connexion neutralisé, évasion d'attribut comprise ; ligne d'annuaire fautive ignorée sans priver les autres ; clé illisible fatale au démarrage ; **cloisonnement** — code et jeton de rafraîchissement d'un établissement refusés par un autre, `supcom/alice` et `enit/alice` sont deux identités, entrée d'annuaire ou client sans locataire refusé |
| `arch-tests` | ES-AUZ-01 sur `api-1.0.war` et `iam-1.0.war` |

**Transport**, mesuré sur WildFly 42.0.0.Final / Java 25 : 16 assertions HTTP au-dessus
de TLS 1.3 — routage des quatre hôtes, cloisonnement, CORS (sosie `examguard-local`
rejeté), TLS 1.2 refusé, ALPN négociant `h2` — et `testssl.sh` 3.2.5, implémentation hors
ligne du barème SSL Labs : **A+, score 97**, aucune des dix-sept vulnérabilités testées.

*Key Exchange* reste à 90 : le barème note cette rubrique sur la plus faible des deux
clés en jeu, et la JVM propose `x25519` pour l'échange éphémère. A+ avec 90 sur cette
rubrique est le résultat attendu, non un défaut.

---

## État

| | |
|---|---|
| ✅ | Durcissement du transport — TLS 1.3 seul, HSTS, CAA, quatre hôtes cloisonnés, scripts de retour arrière |
| ✅ | Barrière de construction ArchUnit (ES-AUZ-01) |
| ✅ | Dissimulation — empreinte PDF géométrique, 3× redondance, ajustement moindres carrés |
| ✅ | **Watermarking (F-10)** — filigrane DWT–DCT–QIM de 48 bits par session, bandeau sans perte et mention visible sur chaque page. Format A4 conservé. Recherche par session disponible pour l’auditeur. [Implémentation et limites](backend/examguard-marking/WATERMARKING.md) |
| ✅ | **Sceau PNG (F-08 et F-09)** — manifeste signé et chiffré dans un sceau RVB de la dernière page. Une [clé de signature dédiée](deploy/db/README.md#clés-et-wildfly) est requise avant publication. [Format, vérification et limites](backend/examguard-marking/SEAL.md) |
| ✅ | C-I-D — AES-256-GCM, SHA-256, preuves Ed25519 |
| ✅ | Identité — **OAuth 2.1, code d'autorisation + PKCE S256**, octroi sans état, PASETO v4.public, Argon2id, pré-hachage SHA3-224, contrôle d'accès appliqué |
| ✅ | **Multi-établissement** — cloisonnement porté par le pied du jeton, imposé par le compilateur, clés de marquage dérivées par établissement |
| ✅ | **Distribution persistante** — sessions, versions, exemplaires, quotas et reçus signés sur PostgreSQL. Les PDF chiffrés et les clés versionnées permettent de vérifier les exemplaires après redémarrage. [Configuration et parcours local](deploy/db/README.md) |
| ✅ | **Annuaire PostgreSQL** — l'IAM lit les comptes persistants via un DataSource dédié. La publication valide la liste des responsables actifs dans le même établissement. [Configuration et parcours local](deploy/db/README.md) |
| ✅ | **Consultation des exemplaires (F-07, responsable)** — le responsable peut lister ses exemplaires publiés, connaître leur disponibilité et retrouver leur lien de téléchargement. [API et pagination](deploy/db/README.md#parcours-à-vérifier) |
| ✅ | **Frontoffice responsable** — connexion OAuth avec PKCE, liste paginée des exemplaires et téléchargement avec actualisation du quota. [Configuration et recette](frontends/frontoffice/README.md) |
| 🔜 | `credential-store` Elytron (ES-CRY-03), pour que les clés ne transitent plus par des propriétés système |
| 🔜 | Détection de réutilisation des jetons de rafraîchissement, registre de révocation, second facteur TOTP |
| 🔜 | `Content-Security-Policy` (ES-INT-04), `max-post-size` / `read-timeout` (ES-DSP-02) |
| 🔜 | Autorité interne, certificats clients, démonstration de CRL |

### Limites assumées, à connaître avant de lire le code

- **Stockage en mémoire.** `ExamCopyStore` plafonne à 4 exemplaires et ses clés sont
  tirées au démarrage : un redéploiement rend les preuves précédentes invérifiables. La
  classe le dit dès sa première ligne. C'est le prochain chantier.
- **L'annuaire est lu une fois, au démarrage.** Changer un compte — ou ajouter un
  établissement — demande un redéploiement. La bascule vers PostgreSQL lève cette limite.
- **Les établissements partagent une origine navigateur.** Le cloisonnement est complet
  côté serveur, mais `/api/t/supcom/…` et `/api/t/enit/…` sont le même hôte : cookies,
  `localStorage` et CSP ne sont pas séparés par le navigateur. Un sous-domaine par
  établissement l'apporterait, au prix d'un certificat joker — donc d'un changement
  d'enregistrement CAA, qui interdit aujourd'hui explicitement les jokers, et d'un passage
  de la validation HTTP-01 à DNS-01. Le choix est assumé, pas oublié.
- **Une seule clé signe pour tous les établissements.** Le cloisonnement est
  cryptographique dans son effet — le pied entre dans la signature — mais pas dans sa
  clé : compromettre la clé compromet tous les établissements à la fois. Des clés par
  établissement supprimeraient ce couplage, au prix d'une distribution de clés publiques
  par établissement sur l'API.
- **Pas de révocation.** La seule borne sur un jeton d'accès volé est son expiration,
  d'où les quinze minutes. Le `jti` est déjà émis, en prévision d'un registre.
- **L'unicité d'usage des codes est le seul état qui subsiste, et il est local.**
  La RFC exige qu'un code ne serve qu'une fois ; or rien dans une signature ne dit si
  elle a déjà été présentée. `ReplayGuard` retient donc les `jti` consommés — bornés à
  60 secondes, plafonnés à 100 000 entrées, et il refuse plutôt que d'oublier quand le
  plafond est atteint. Ce registre est **local à la machine** : derrière un répartiteur
  sans affinité, deux instances ne le partagent pas et un code pourrait être échangé une
  fois sur chacune. Avec une seule instance la question ne se pose pas ; la noter vaut
  mieux que la laisser croire résolue.
- **La rotation des jetons de rafraîchissement n'a pas de détection de réutilisation.**
  Voir passer deux fois le même jeton signifierait qu'il a fuité et devrait invalider
  toute la lignée. Le détecter demande de retenir les jetons consommés pendant leurs
  huit heures de vie — ce n'est plus une garde bornée mais un véritable stockage de
  sessions. C'est exactement le point où l'absence d'état cesse d'être tenable, et ce
  que PostgreSQL apportera. En l'état, un jeton de rafraîchissement dérobé reste
  utilisable jusqu'à son expiration, en parallèle du jeton légitime.
- **Le formulaire de connexion n'exécute pas le pré-hachage SHA3-224.** Il est servi sans
  aucun script — choix délibéré sur la page la plus exposée du serveur — donc le mot de
  passe arrive en clair et c'est le serveur qui applique SHA3-224. Le confinement
  qu'apportait le pré-hachage navigateur ne joue pas sur ce chemin ; ce qui subsiste, et
  qui est l'essentiel, c'est que l'empreinte stockée reste celle de
  `SHA3-224(mot_de_passe)`, identique pour les deux chemins. Un client qui calcule le
  pré-hachage lui-même reste donc compatible, sans migration d'annuaire. SHA3 étant
  **absent de la Web Crypto API**, une bibliothèque JavaScript sera nécessaire.
- **Les métadonnées ne sont pas à l'emplacement exact de la RFC 8414.** Le WAR est
  déployé sous `/iam`, donc le document est servi à
  `/iam/oauth/.well-known/oauth-authorization-server` et non à la racine de l'hôte. Un
  client qui suit la découverte à la lettre ne le trouvera pas sans une règle de
  réécriture.
- **L'empreinte ne survit qu'aux transformations qui préservent le texte.** Retaper le
  sujet, le passer à l'OCR ou le photographier la détruit : `detect` abandonne dès que
  l'empreinte du texte normalisé diffère. Le système trace un **fichier** divulgué, pas
  une information divulguée.
- **Les routes de démonstration C-I-D sont fermées par défaut**
  (`-Dexamguard.copies.demo.enabled`), et répondent 404 — et non 403 — quand elles sont
  désactivées : une route ne doit pas signaler sa propre existence.

---

## Documentation

| | |
|---|---|
| [`deploy/README.md`](deploy/README.md) | pourquoi la configuration WildFly est écrite ainsi — pièges du CLI, décisions de transport |
| [`deploy/PROD.md`](deploy/PROD.md) | mode opératoire de mise en ligne : DNS, CAA, certificat Let's Encrypt, renouvellement, recette |
