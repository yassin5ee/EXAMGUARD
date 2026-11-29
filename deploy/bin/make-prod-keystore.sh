#!/usr/bin/env bash
#
# Convertit le certificat de production (PEM, emis par une autorite publique) en
# magasin PKCS12 lisible par Elytron.
#
#   set -a; . /etc/examguard/tls.env; set +a
#   JBOSS_HOME=/opt/wildfly ./deploy/bin/make-prod-keystore.sh
#
# Ce script est aussi le crochet de deploiement de certbot : lorsqu'il est appele
# depuis /etc/letsencrypt/renewal-hooks/deploy/, certbot renseigne la variable
# RENEWED_LINEAGE, qui pointe sur le repertoire de la lignee renouvelee. Le script
# la prefere alors a LETSENCRYPT_LIVE, de sorte qu'un renouvellement portant sur
# une autre lignee ne reecrive pas le magasin d'ExamGuard.
#
# Le pendant pour le poste de developpement est make-dev-cert.sh (autorite mkcert).
# Voir deploy/PROD.md, etape 5.
#
# Idempotent : relancable sans effet de bord, c'est d'ailleurs ainsi qu'il est
# rejoue a chaque renouvellement.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROPS="$REPO_ROOT/deploy/wildfly/properties/tls-prod.properties"

: "${JBOSS_HOME:?JBOSS_HOME doit pointer sur le repertoire WildFly}"
: "${EXAMGUARD_TLS_PASSWORD:?EXAMGUARD_TLS_PASSWORD doit etre defini (voir /etc/examguard/tls.env)}"

WILDFLY_USER="${WILDFLY_USER:-wildfly}"

# Lignee certbot. RENEWED_LINEAGE est pose par certbot lui-meme ; en appel manuel
# on retombe sur le chemin par defaut, surchargeable.
LIVE="${RENEWED_LINEAGE:-${LETSENCRYPT_LIVE:-/etc/letsencrypt/live/examguard.tr3m0x.me}}"

for f in fullchain.pem privkey.pem; do
  [[ -r "$LIVE/$f" ]] || {
    echo "introuvable ou illisible : $LIVE/$f" >&2
    echo "emettre d'abord le certificat (voir deploy/PROD.md, etape 4)" >&2
    exit 1
  }
done

# Le nom du magasin n'est pas code en dur ici : il est lu dans le meme fichier que
# celui dont configure.sh se sert, pour que les deux ne puissent pas diverger.
STORE_NAME="$(sed -n 's/^tls[.]keystore[.]path=//p' "$PROPS" | tail -n 1)"
[[ -n "$STORE_NAME" ]] || { echo "tls.keystore.path absent de $PROPS" >&2; exit 1; }

# tls.keystore.relative-to vaut jboss.server.config.dir, qui resout ici.
DEST_DIR="$JBOSS_HOME/standalone/configuration"
DEST="$DEST_DIR/$STORE_NAME"
[[ -d "$DEST_DIR" ]] || { echo "repertoire de configuration introuvable : $DEST_DIR" >&2; exit 1; }

# Fichier temporaire dans le repertoire de destination, donc sur le meme systeme
# de fichiers : le mv final est atomique. Sans cela le serveur pourrait lire un
# magasin a moitie ecrit -- une relecture de key-store peut survenir a tout
# moment, pas seulement au demarrage.
TMP="$(mktemp "$DEST.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
chmod 600 "$TMP"

# -passout env: plutot que pass: -- la seconde forme exposerait le mot de passe
# dans la table des processus le temps de la conversion.
#
# Aucun -legacy : OpenSSL 3 chiffre par defaut en AES-256-CBC avec derivation
# PBKDF2, format que Java 25 lit sans reserve. C'est l'inverse qui pose probleme
# (un PKCS12 ancien, en pbeWithSHA1And40BitRC2-CBC, comme en produit mkcert).
openssl pkcs12 -export \
  -in "$LIVE/fullchain.pem" \
  -inkey "$LIVE/privkey.pem" \
  -name examguard \
  -out "$TMP" \
  -passout env:EXAMGUARD_TLS_PASSWORD

# Le serveur tourne sous un compte non privilegie et doit pouvoir lire le magasin,
# personne d'autre. Le chown exige root : en appel non privilegie on se contente
# d'avertir, le proprietaire etant alors deja le bon dans le cas courant.
if [[ "$(id -u)" -eq 0 ]]; then
  chown "$WILDFLY_USER":"$WILDFLY_USER" "$TMP"
else
  echo "### non-root : proprietaire de $STORE_NAME laisse inchange" >&2
fi

mv -f "$TMP" "$DEST"
trap - EXIT

echo "### magasin ecrit : $DEST"
openssl pkcs12 -in "$DEST" -nokeys -passin env:EXAMGUARD_TLS_PASSWORD 2>/dev/null \
  | openssl x509 -noout -subject -enddate -ext subjectAltName
