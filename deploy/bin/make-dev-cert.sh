#!/usr/bin/env bash
#
# Genere le certificat TLS du poste de developpement et le depose dans la
# configuration WildFly.
#
#   ./deploy/bin/make-dev-cert.sh
#
# Le certificat couvre les quatre noms de l'environnement de developpement. Il est
# signe par l'autorite locale de mkcert, installee une fois pour toutes dans les
# magasins de confiance du systeme et des navigateurs par "mkcert -install".
#
# Ce script ne concerne QUE le developpement. En production le certificat provient
# d'une autorite publique ; voir deploy/README.md, section « TLS ».

set -euo pipefail

KEYSTORE_NAME="examguard-dev.p12"
# Mot de passe par defaut de mkcert, repris tel quel dans tls-dev.properties.
KEYSTORE_PASSWORD="changeit"

NAMES=(
  examguard.local
  admin.examguard.local
  api.examguard.local
  iam.examguard.local
)

: "${JBOSS_HOME:?JBOSS_HOME doit pointer sur le repertoire WildFly}"
[[ -d "$JBOSS_HOME/standalone/configuration" ]] \
  || { echo "introuvable : $JBOSS_HOME/standalone/configuration" >&2; exit 1; }

command -v mkcert >/dev/null 2>&1 \
  || { echo "mkcert est requis : https://github.com/FiloSottile/mkcert" >&2; exit 1; }

CAROOT="$(mkcert -CAROOT)"
[[ -f "$CAROOT/rootCA.pem" ]] \
  || { echo "autorite locale absente : lancer d'abord 'mkcert -install'" >&2; exit 1; }

DEST="$JBOSS_HOME/standalone/configuration/$KEYSTORE_NAME"

echo "### Certificat de developpement ExamGuard"
echo "### autorite locale : $CAROOT/rootCA.pem"
echo "### destination     : $DEST"

mkcert -pkcs12 -p12-file "$DEST" "${NAMES[@]}"
chmod 600 "$DEST"

echo
echo "### Certificat genere. Mot de passe du magasin : $KEYSTORE_PASSWORD"
echo "### (valeur par defaut de mkcert, reprise dans tls-dev.properties)"
echo
echo "### curl ne connait pas cette autorite : lui passer --cacert"
echo "###   curl --cacert $CAROOT/rootCA.pem https://api.examguard.local:8443/api/health"
