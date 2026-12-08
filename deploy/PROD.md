# Mise en production — ExamGuard sur VPS

Ce document est le mode opératoire destiné à la personne qui installe le VPS. Il
part d'une machine nue et s'arrête à une instance servant les quatre hôtes
virtuels en TLS 1.3 derrière le port 443, avec un certificat public renouvelé
automatiquement.

`deploy/README.md` explique **pourquoi** la configuration est écrite comme elle
l'est. Ce fichier-ci dit **quoi taper**. En cas de contradiction, c'est le
README qui fait référence.

---

## Résumé : ce qui est déjà fait, ce qui reste

Le dépôt contient toute la configuration WildFly, et elle est vérifiée en
développement : TLS 1.3 uniquement, quatre hôtes virtuels, cloisonnement CORS,
note A+ à l'analyse `testssl.sh`. Les scripts sont idempotents et prennent
`prod` en argument — **il n'y a aucune configuration WildFly à écrire.**

Ce qui reste est entièrement extérieur au dépôt :

| # | Étape                                           | Qui                  |
|---|-------------------------------------------------|----------------------|
| 1 | Enregistrements DNS (4 × A, 1 × CAA)            | propriétaire du domaine |
| 2 | Préparation de l'hôte (paquets, compte, pare-feu) | VPS               |
| 3 | Autoriser WildFly à ouvrir les ports 80 et 443  | VPS                  |
| 4 | Premier certificat Let's Encrypt                | VPS                  |
| 5 | Magasin PKCS12 + crochets de renouvellement     | VPS                  |
| 6 | `configure.sh prod` + `deploy.sh prod`          | VPS                  |
| 7 | Recette                                         | VPS                  |

L'étape 1 n'est pas sur le VPS : elle se fait dans l'interface du registrar et
doit être terminée **avant** l'étape 4, sans quoi la validation ACME échoue.

---

## 0. Prérequis

- Un VPS Linux x86-64, Debian 12 / Ubuntu 24.04 ou équivalent, accès `root`.
- **Une adresse IPv4 publique et stable.** Pas de NAT devant, pas d'IP
  dynamique : la validation ACME se fait par une connexion entrante sur le
  port 80 depuis les serveurs de Let's Encrypt.
- Les ports 80 et 443 joignables depuis l'extérieur. Certains hébergeurs les
  filtrent par défaut au niveau de leur propre pare-feu, en amont de la machine —
  à vérifier dans leur console, pas seulement avec `ufw`.
- 2 Gio de RAM au minimum. WildFly 42 avec deux WAR tient dans moins, mais la
  marge évite d'avoir à régler le tas de la JVM.
- Java 25 et PostgreSQL 18 (version de référence du projet).

Un mot sur le dimensionnement : rien ici n'est gourmand. Le plus petit VPS de
n'importe quel hébergeur suffit.

---

## 1. DNS — à faire avant tout le reste

Quatre enregistrements `A`, tous vers la même adresse IPv4 du VPS. Les noms sont
ceux que portent les `.properties` de production ; ils ne sont pas libres.

| Type | Hôte              | Valeur        |
|------|-------------------|---------------|
| A    | `examguard`       | `<IP du VPS>` |
| A    | `admin.examguard` | `<IP du VPS>` |
| A    | `api.examguard`   | `<IP du VPS>` |
| A    | `iam.examguard`   | `<IP du VPS>` |

Soit, en noms complets : `examguard.tr3m0x.me`, `admin.examguard.tr3m0x.me`,
`api.examguard.tr3m0x.me`, `iam.examguard.tr3m0x.me`.

Quatre enregistrements plats plutôt qu'un joker `*.examguard` : un joker
imposerait un certificat joker, donc une validation DNS-01, donc un jeton d'API
du registrar sur le VPS. Quatre noms explicites se valident en HTTP-01 sans
confier de secret à la machine.

Ne pas ajouter d'enregistrement pour `examguard` s'il en existe déjà un : vérifier
d'abord ce que contient la zone.

### Enregistrement CAA

Le CAA restreint les autorités de certification habilitées à émettre pour le
domaine. Il se pose **à l'apex**, pas sur les sous-domaines : la vérification
remonte l'arbre des noms, donc un enregistrement sur `tr3m0x.me` couvre les
quatre hôtes.

| Type | Hôte | Indicateur | Étiquette   | Valeur             |
|------|------|-----------|-------------|--------------------|
| CAA  | `@`  | `0`       | `issue`     | `letsencrypt.org`  |
| CAA  | `@`  | `0`       | `issuewild` | `;`                |

`issuewild ";"` interdit explicitement les certificats joker : le `;` est la
valeur vide normalisée, qui ne correspond à aucune autorité. Comme le projet
n'en utilise pas, autant fermer la possibilité.

**Avertissement, à lire avant de poser cet enregistrement.** Le CAA s'applique à
toute la zone, y compris à ce qui vit déjà sur `tr3m0x.me`. Le blog hébergé sur
GitHub Pages à l'apex obtient son certificat via Let's Encrypt, donc la règle
ci-dessus ne le casse pas — mais elle le casserait si GitHub changeait
d'autorité. Un CAA n'affecte que les émissions **futures** : un certificat déjà
émis continue de fonctionner. Vérifier après propagation :

```bash
dig +short CAA tr3m0x.me
```

Resserrer plus tard, après la première émission, en ajoutant
`accounturi=<URI du compte ACME>` à l'étiquette `issue` (RFC 8657) : l'émission
est alors liée non seulement à Let's Encrypt mais à **ce** compte. L'URI se lit
dans `/etc/letsencrypt/accounts/.../regr.json`. Facultatif, et à ne faire
qu'une fois le renouvellement automatique prouvé.

### Vérifier avant de continuer

```bash
for h in examguard admin.examguard api.examguard iam.examguard; do
  printf '%-28s %s\n' "$h.tr3m0x.me" "$(dig +short A "$h.tr3m0x.me" @8.8.8.8)"
done
```

Les quatre lignes doivent afficher l'IP du VPS. Tant que ce n'est pas le cas,
l'étape 4 échouera — et chaque échec consomme du quota auprès de Let's Encrypt.

---

## 2. Préparation de l'hôte

```bash
apt update && apt upgrade -y
apt install -y openjdk-25-jdk-headless postgresql-18 certbot git curl openssl
```

Si les dépôts de la distribution ne proposent pas ces versions : Java 25 par
Adoptium ou le paquet `temurin-25-jdk`, PostgreSQL 18 par le dépôt
`apt.postgresql.org`. Ne pas se rabattre sur une version antérieure sans le dire
à l'équipe — la version de Java conditionne les API cryptographiques utilisées
par le code (`KDF`, Ed25519).

### Pare-feu

```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
```

Seuls 80 et 443 sont ouverts, plus SSH. **L'interface de gestion WildFly (9990)
n'est pas ouverte et ne doit pas l'être** : l'unité systemd la lie à `127.0.0.1`
(`-bmanagement 127.0.0.1`), et `jboss-cli` est joint depuis la machine ou au bout
d'un tunnel SSH. C'est l'exigence ES-CFG-02.

Le port 80 reste ouvert bien que tout soit en HTTPS : il sert la redirection
`http-to-https` et la validation ACME.

### Installer WildFly

```bash
git clone https://github.com/yassin5ee/EXAMGUARD.git /opt/examguard-src
cd /opt/examguard-src
./deploy/bin/install-wildfly.sh        # en root : crée le compte, l'unité systemd
```

Le script installe WildFly 42.0.0.Final dans `/opt/wildfly-42.0.0.Final`, pointe
`/opt/wildfly` dessus, crée le compte système `wildfly` sans interpréteur de
connexion, crée `/var/opt/wildfly/www/{root,admin}` et écrit
`/etc/systemd/system/wildfly.service`. Il vérifie le condensat SHA-256 de
l'archive et sa signature OpenPGP.

**Ne pas démarrer le service maintenant.** Le contexte TLS n'existe pas encore et
le port 80 doit rester libre pour la première émission du certificat.

### Contenu statique des deux PWA

Pour le frontoffice, utiliser le contenu de l'artefact `frontoffice` de la CI,
ou construire le répertoire `dist` avec Node.js sur la machine de préparation.

```bash
npm --prefix /opt/examguard-src/frontends/frontoffice ci
npm --prefix /opt/examguard-src/frontends/frontoffice run build
install -d -o wildfly -g wildfly /var/opt/wildfly/www/root /var/opt/wildfly/www/admin
cp -rT /opt/examguard-src/frontends/frontoffice/dist /var/opt/wildfly/www/root
cp -rT /opt/examguard-src/frontends/admin       /var/opt/wildfly/www/admin
chown -R wildfly:wildfly /var/opt/wildfly/www
```

Contrairement au développement, les `.properties` de production ne pointent pas
sur le dépôt : ils pointent sur `/var/opt/wildfly/www/...`. Le contenu doit donc
y être recopié à chaque mise à jour du frontend.
Le client OAuth `frontoffice-supcom` doit enregistrer l'URI exacte
`https://examguard.tr3m0x.me/callback`. [Parcours et configuration](../frontends/frontoffice/README.md)

---

## 3. Autoriser WildFly à ouvrir les ports 80 et 443

C'est le point qui surprend. WildFly tourne sous le compte non privilégié
`wildfly` ; sous Linux, un processus non privilégié ne peut pas se lier à un port
inférieur à 1024. Et `standalone.xml` écoute par défaut sur **8080 et 8443**.

Deux choses à régler, donc : le numéro de port, et le droit de l'ouvrir.

`install-wildfly.sh` écrit désormais une unité qui fait les deux :

```ini
ExecStart=/opt/wildfly/bin/standalone.sh -c standalone.xml -b 0.0.0.0 \
          -bmanagement 127.0.0.1 -Djboss.http.port=80 -Djboss.https.port=443
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

`jboss.http.port` et `jboss.https.port` sont des expressions dans
`standalone.xml` : les surcharger par `-D` suffit, aucun `write-attribute` n'est
nécessaire. `AmbientCapabilities` accorde au processus la seule capacité
`CAP_NET_BIND_SERVICE` — ouvrir un port privilégié — sans lui donner `root` ;
`CapabilityBoundingSet` retire toutes les autres. Ce mécanisme reste compatible
avec `NoNewPrivileges=yes`, déjà posé par l'unité.

Pour tester sur d'autres ports avant bascule :

```bash
HTTP_PORT=8080 HTTPS_PORT=8443 ./deploy/bin/install-wildfly.sh
```

### Ne pas rediriger par `iptables` — et pourquoi

La solution réflexe est de laisser WildFly sur 8080/8443 et de rediriger
80 → 8080 et 443 → 8443 en DNAT. **Elle casse deux filtres**, en silence.

Les prédicats des filtres `hsts-header` et `http-to-https` sont littéraux :
`equals(%p,443)` et `equals(%p,80)`. `%p` est le port **local** de la connexion,
celui sur lequel le connecteur a effectivement accepté le socket. Une
redirection DNAT réécrit la destination avant que le socket n'arrive à Undertow,
qui voit donc 8443 — les deux prédicats ne se déclenchent jamais, et le serveur
ne renvoie **ni HSTS ni redirection**, sans qu'aucun journal ne le signale.

Le raisonnement derrière ces prédicats est développé dans
`deploy/README.md`, section « Décision prise : ports du prédicat ». Le résumé
utile ici : écouter réellement sur 80 et 443 est une condition de fonctionnement,
pas une préférence de style.

---

## 4. Premier certificat Let's Encrypt

Un seul certificat portant les quatre noms comme SAN. Let's Encrypt est gratuit,
sans contrepartie et sans limite d'usage ; les quotas (quelques dizaines
d'émissions par domaine et par semaine) sont hors d'atteinte pour ce projet.

### Répétition à blanc, d'abord

```bash
systemctl stop wildfly 2>/dev/null || true   # le port 80 doit être libre

certbot certonly --standalone --dry-run \
  --key-type ecdsa --elliptic-curve secp384r1 \
  --agree-tos --no-eff-email -m <adresse@technique> \
  -d examguard.tr3m0x.me \
  -d admin.examguard.tr3m0x.me \
  -d api.examguard.tr3m0x.me \
  -d iam.examguard.tr3m0x.me
```

`--dry-run` vise l'environnement de recette de Let's Encrypt : il valide le DNS,
l'accessibilité du port 80 et le CAA sans rien consommer du quota de production.
**Ne jamais lancer la commande réelle avant qu'il passe.** Une configuration DNS
fautive, retentée dix fois en production, épuise le quota pour la semaine.

### Émission réelle

La même commande sans `--dry-run` :

```bash
certbot certonly --standalone \
  --key-type ecdsa --elliptic-curve secp384r1 \
  --agree-tos --no-eff-email -m <adresse@technique> \
  -d examguard.tr3m0x.me \
  -d admin.examguard.tr3m0x.me \
  -d api.examguard.tr3m0x.me \
  -d iam.examguard.tr3m0x.me
```

Résultat dans `/etc/letsencrypt/live/examguard.tr3m0x.me/` — le répertoire porte
le nom du **premier** `-d`, qui devient le nom de la lignée. Il contient
`fullchain.pem` (feuille + intermédiaire) et `privkey.pem`.

### Les choix de cette commande

- **`--standalone`, et non `--webroot`.** `certbot` lève son propre serveur le
  temps de la validation, ce qui exige le port 80 libre, donc WildFly arrêté.
  C'est volontaire : la même commande fonctionne pour la première émission et
  pour tous les renouvellements, et rien n'est à ajouter dans Undertow. Le prix
  est une vingtaine de secondes d'indisponibilité tous les soixante jours, à une
  heure creuse. La variante sans coupure est décrite plus bas.
- **`--key-type ecdsa --elliptic-curve secp384r1`.** Clé ECDSA P-384 plutôt que
  RSA 2048 : poignée de main plus légère et clé plus robuste. En développement
  `mkcert` n'émet que du RSA 2048, ce qui plafonne la note *Key Exchange* à 90 ;
  voir la section Recette pour ce qu'il faut en attendre réellement.
- **`-m <adresse@technique>`.** Let's Encrypt y envoie les avertissements
  d'expiration. Mettre une adresse d'équipe réellement relevée, pas une adresse
  personnelle jetable : c'est le dernier filet si le renouvellement automatique
  casse.
- **Quatre `-d` sur une seule lignée**, et non quatre certificats. Un seul
  magasin à produire, un seul renouvellement à surveiller.

### Secret du magasin

Le mot de passe du PKCS12 est tiré une fois et rangé dans un fichier lisible par
`root` seul.

```bash
install -d -m 700 /etc/examguard
umask 077
printf 'EXAMGUARD_TLS_PASSWORD=%s\n' "$(openssl rand -base64 32)" > /etc/examguard/tls.env
chmod 600 /etc/examguard/tls.env
```

Soyons francs sur ce que ce mot de passe protège : presque rien. Il chiffre un
fichier qui se trouve sur la même machine que la clé privée en clair dans
`/etc/letsencrypt`, et il est lisible par le compte qui peut déjà tout. Ce qui
protège réellement la clé, ce sont les permissions du fichier — d'où le `600` et
le compte `wildfly`. Le mot de passe existe parce que le format PKCS12 en exige
un et parce qu'Elytron le réclame. L'étape suivante du durcissement est un
`credential-store` Elytron (ES-CRY-03), pour qu'il ne transite plus par
l'environnement d'un processus.

---

## 5. Magasin PKCS12 et renouvellement automatique

WildFly ne lit pas les fichiers PEM d'un `key-store` PKCS12 : il faut convertir.
`deploy/bin/make-prod-keystore.sh` s'en charge et sert aussi de crochet de
déploiement à `certbot`.

```bash
set -a; . /etc/examguard/tls.env; set +a
JBOSS_HOME=/opt/wildfly ./deploy/bin/make-prod-keystore.sh
```

Il écrit `/opt/wildfly/standalone/configuration/examguard-prod.p12`, en
`wildfly:wildfly` et mode `600`, par un fichier temporaire puis un `mv` atomique —
le serveur ne peut jamais lire un magasin à moitié écrit.

### Les trois crochets

`certbot` installe une minuterie systemd qui lance `certbot renew` deux fois par
jour, **sans argument**. Les options `--pre-hook` et compagnie passées en ligne de
commande ne sont donc pas rejouées : les crochets doivent vivre dans les
répertoires que `renew` lit tout seul.

```bash
cat > /etc/letsencrypt/renewal-hooks/pre/10-stop-wildfly.sh <<'EOF'
#!/bin/sh
systemctl stop wildfly
EOF

cat > /etc/letsencrypt/renewal-hooks/deploy/20-examguard-keystore.sh <<'EOF'
#!/bin/sh
set -e
. /etc/examguard/tls.env
export EXAMGUARD_TLS_PASSWORD JBOSS_HOME=/opt/wildfly
exec /opt/examguard-src/deploy/bin/make-prod-keystore.sh
EOF

cat > /etc/letsencrypt/renewal-hooks/post/90-start-wildfly.sh <<'EOF'
#!/bin/sh
systemctl start wildfly
EOF

chmod 700 /etc/letsencrypt/renewal-hooks/*/*.sh
```

L'ordre est imposé par `certbot` : `pre` → validation → émission → `deploy` →
`post`. Le magasin est donc régénéré pendant que WildFly est arrêté, et le
serveur redémarre sur le nouveau fichier. Aucun `reload` n'est nécessaire, et il
n'y a aucune fenêtre où le serveur tourne avec un magasin périmé.

Les crochets `pre` et `post` ne sont joués **que si un certificat est
effectivement dû** : les deux passages quotidiens de la minuterie ne redémarrent
pas le serveur pour rien.

### Vérifier le renouvellement sans attendre soixante jours

```bash
certbot renew --dry-run
systemctl status wildfly      # doit être actif à la fin
```

Attention : `--dry-run` **ne joue pas** le crochet `deploy` (rien n'est
réellement émis), mais il joue bien `pre` et `post` — le service est donc arrêté
puis redémarré. C'est le comportement attendu ; le tester une fois vaut mieux que
de le découvrir la nuit du renouvellement.

Pour forcer un vrai cycle complet, crochet `deploy` inclus :
`certbot renew --force-renewal`. À n'utiliser qu'une fois : chaque appel consomme
le quota d'émissions identiques.

### Variante sans coupure

Si l'interruption de vingt secondes est jugée inacceptable, la validation HTTP-01
peut être servie par WildFly lui-même : un `handler=file` unique sur
`/var/lib/examguard/acme`, référencé par une `location=/.well-known/acme-challenge`
sur chacun des quatre hôtes virtuels, puis `certbot --webroot -w /var/lib/examguard/acme`.

Deux remarques avant de s'y engager. D'abord, cette voie ne marche pas pour la
**première** émission : la redirection `http-to-https` du port 80 renvoie le
validateur vers un HTTPS qui n'a pas encore de certificat valide. Il faut donc de
toute façon émettre une première fois en `--standalone`. Ensuite, ces quatre
`location` sont de la configuration WildFly : leur place est dans un
`50-acme.cli` gardé et idempotent comme les quatre autres scripts, pas dans des
commandes tapées à la main. Tant que ce script n'existe pas, `--standalone` est
la bonne réponse.

### Après une montée de version de WildFly

`install-wildfly.sh` installe chaque version dans son propre répertoire et
déplace le lien `/opt/wildfly`. Le magasin vit dans
`standalone/configuration/` de la version, donc **sous l'ancien répertoire**.
Après une bascule, rejouer :

```bash
set -a; . /etc/examguard/tls.env; set +a
JBOSS_HOME=/opt/wildfly ./deploy/bin/make-prod-keystore.sh
./deploy/bin/configure.sh prod
```

---

## 6. Configuration et déploiement

```bash
cd /opt/examguard-src
export JBOSS_HOME=/opt/wildfly
set -a; . /etc/examguard/tls.env; set +a

systemctl start wildfly        # les ports 80/443 sont désormais à lui

./mvnw -B clean verify         # produit api-1.0.war et iam-1.0.war
./deploy/bin/configure.sh prod # joue les 4 scripts .cli, puis un reload
./deploy/bin/deploy.sh prod    # pousse les deux WAR
```

`EXAMGUARD_TLS_PASSWORD` doit être dans l'environnement : `configure.sh`
l'injecte dans `tls-prod.properties` au moment du rendu, et le mot de passe ne
figure donc jamais dans le dépôt. Sans cette variable, le `credential-reference`
part vide et le listener refuse de démarrer.

`configure.sh` s'arrête avec un message explicite si
`examguard-prod.p12` est absent — l'étape 5 n'est pas contournable.

Les deux scripts sont idempotents : les rejouer est sans effet de bord, et c'est
ainsi que le pipeline les utilise.

### Si quelque chose tourne mal

Le retour arrière du contexte TLS est une seule commande. Les ressources livrées
par WildFly (`applicationKS`, `applicationKM`, `applicationSSC`) n'ont pas été
modifiées :

```bash
/opt/wildfly/bin/jboss-cli.sh --connect \
  --command='/subsystem=undertow/server=default-server/https-listener=https:write-attribute(name=ssl-context,value=applicationSSC)'
```

Le serveur repart alors sur un certificat autosigné — mauvais pour un visiteur,
suffisant pour diagnostiquer.

---

## 7. Recette

### Routage des quatre hôtes

```bash
for h in examguard admin.examguard api.examguard iam.examguard; do
  printf '%-28s %s\n' "$h" "$(curl -sS -o /dev/null -w '%{http_code}' "https://$h.tr3m0x.me/")"
done
```

### Redirection et HSTS — les deux filtres que le port conditionne

```bash
curl -sSI http://examguard.tr3m0x.me/ | grep -i '^HTTP/\|^location'
# attendu : 302 (ou 301) + Location: https://examguard.tr3m0x.me/

curl -sSI https://examguard.tr3m0x.me/ | grep -i strict-transport-security
# attendu : max-age=63072000; includeSubDomains
```

Si ces deux vérifications échouent alors que le reste fonctionne, le serveur
n'écoute pas réellement sur 80 et 443 — relire l'étape 3.

### TLS 1.3 uniquement, par la négative

```bash
curl -sS --tlsv1.2 --tls-max 1.2 https://api.examguard.tr3m0x.me/api/health  # doit ÉCHOUER
curl -sS --tlsv1.3            https://api.examguard.tr3m0x.me/api/health  # doit répondre
```

Le premier échec est le résultat attendu : c'est ainsi que l'exigence TLS 1.3 se
démontre.

### Cloisonnement des deux applications

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://iam.examguard.tr3m0x.me/api/health  # attendu 404
curl -sS -o /dev/null -w '%{http_code}\n' https://api.examguard.tr3m0x.me/api/health  # attendu 200
```

### Contrôle d'origine CORS

```bash
curl -sSI -H 'Origin: https://examguard.tr3m0x.me' https://api.examguard.tr3m0x.me/api/health \
  | grep -i access-control-allow-origin          # doit refléter l'origine

curl -sSI -H 'Origin: https://examguard-tr3m0x.me' https://api.examguard.tr3m0x.me/api/health \
  | grep -i access-control-allow-origin          # ne doit RIEN renvoyer
```

Le second cas est un sosie : tiret au lieu du point. S'il est accepté, le motif
d'origine a été réécrit avec des contre-obliques — voir le piège n° 1 du README.

### CAA et chaîne

```bash
dig +short CAA tr3m0x.me
echo | openssl s_client -connect api.examguard.tr3m0x.me:443 \
       -servername api.examguard.tr3m0x.me 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

Le SAN doit contenir exactement les quatre noms, l'émetteur être Let's Encrypt,
et la validité couvrir environ 90 jours.

### Analyse externe

C'est ce qui sera regardé en premier : <https://www.ssllabs.com/ssltest/> sur
`api.examguard.tr3m0x.me`, ou la même analyse hors ligne avant de la rendre
publique :

```bash
docker run --rm -ti drwetter/testssl.sh --quiet api.examguard.tr3m0x.me
```

**Ce qu'il faut attendre.** La note A+ est l'objectif, et elle est atteinte avec
un plafond sur une sous-note. Le barème SSL Labs calcule *Key Exchange* sur la
plus faible des deux clés en jeu — celle du certificat et celle de l'échange
éphémère. Le certificat en P-384 est largement au-delà du seuil, mais la JVM
propose `x25519` en premier pour l'échange, ce qui compte comme l'équivalent
d'une clé RSA de 3072 bits et plafonne cette sous-note à 90. **A+ avec Key
Exchange à 90 est le résultat normal et attendu**, pas un défaut à corriger :
forcer P-384 pour l'échange éphémère gagnerait dix points sur une sous-note au
prix de l'interopérabilité, ce qui n'est pas un bon échange.

Les trois réserves qu'affiche l'analyse en développement disparaissent ici :
validité de 822 jours (propre à `mkcert`), absence de CRL et d'URI OCSP, et CAA
introuvable. Si l'une subsiste en production, c'est un vrai signalement.

---

## 8. Ce que ce document ne couvre pas

Ces points sont des exigences réelles du projet, sans rapport avec le transport,
et ne bloquent pas la mise en ligne :

- **Source de données PostgreSQL** en `sslmode=verify-full` (ES-CRY-01). La base
  est à installer, mais sa déclaration dans WildFly n'est pas encore dans le
  dépôt : ne rien improviser ici, cela arrivera avec le socle C-I-D.
- `Content-Security-Policy` (ES-INT-04).
- `max-post-size` et `read-timeout` sur l'`https-listener` (ES-DSP-02).
- Retrait des applications livrées par défaut (ES-CFG-02).
- `credential-store` Elytron (ES-CRY-03), qui remplacera `/etc/examguard/tls.env`.
- `ssl-context` sur l'interface de gestion, puis bascule sur 9993.
- Autorité interne, certificats clients et démonstration de CRL.
- Sauvegardes. Rien dans ce dépôt ne sauvegarde la base ni
  `/etc/letsencrypt`. À traiter avant d'y mettre des données qui comptent.

---

## 9. Dépannage

| Symptôme | Cause probable |
|---|---|
| `certbot` : *Timeout during connect* | port 80 filtré en amont de la machine, ou WildFly pas arrêté. Vérifier depuis l'extérieur, pas depuis le VPS. |
| `certbot` : *CAA record prevents issuance* | l'enregistrement CAA ne nomme pas `letsencrypt.org`, ou n'a pas fini de se propager. |
| `certbot` : *DNS problem: NXDOMAIN* | un des quatre `A` manque, ou le TTL de l'ancienne valeur n'est pas expiré. |
| Le service démarre puis s'arrête, journal `Permission denied` sur un port | `AmbientCapabilities` absente de l'unité, ou ports laissés sur 80/443 sans cette capacité. Étape 3. |
| Le navigateur accède en HTTP sans être redirigé, pas de HSTS | le serveur écoute sur 8080/8443, probablement derrière une redirection DNAT. Étape 3. |
| TLS échoue, `read 0 bytes and written 1568 bytes`, **rien dans `server.log`** | `cipher-suite-names` vide sur le `server-ssl-context`. C'est le piège n° 8 du README. Vérifier que `40-tls.cli` a bien été joué. |
| `WFLYELY00023` ou listener absent au démarrage | `examguard-prod.p12` manquant ou mot de passe faux. `examguardKS` est `required=true` : l'échec est volontairement bruyant. |
| Aucun en-tête CORS pour une origine légitime | motif d'origine réécrit avec des contre-obliques. Piège n° 1 du README. |
| Un lien profond d'une PWA répond 404 avec la bonne page | comportement connu et documenté : le filtre `error-page` sert `index.html` mais conserve le code. Sans incidence sur le fonctionnement. |

Les journaux utiles :

```bash
journalctl -u wildfly -n 200 --no-pager
tail -n 200 /opt/wildfly/standalone/log/server.log
journalctl -u certbot.timer -u certbot.service -n 100 --no-pager
```
