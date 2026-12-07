# Sceau de distribution F-08 et F-09

Chaque exemplaire publié reçoit un sceau ExamGuard de 256 × 256 pixels sur
la dernière page. Le serveur crée une empreinte de texte propre à la copie,
insère le bandeau commun et réserve 62 points en bas de la dernière page pour
le sceau et la mention de diffusion. Le format de papier reste inchangé.
Le serveur relit les trois marques dans le PDF sérialisé avant de calculer le
SHA-256 final, signer la preuve détachée et chiffrer le fichier au repos.

**Déploiement.** Ajouter la clé Ed25519 dédiée au magasin PKCS#12 en suivant
[les instructions WildFly](../../deploy/db/README.md#clés-et-wildfly).
Les tests génèrent leurs propres clés éphémères. Le parcours de démonstration
en mémoire reste inchangé.

## Format v1 de l’annexe A.3

| Position (octets, à partir de 0) | Valeur |
|---|---|
| 0 | Version 1 |
| 1–16 | UUID de session, identifiant d’examen de F-10 |
| 17–32 | UUID de copie, identifiant de distribution |
| 33–38 | 48 bits de poids fort de l’empreinte F-11, sans son CRC |
| 39–46 | Secondes UTC depuis l’époque Unix, entier signé sur 64 bits |
| 47–78 | SHA-256 binaire du PDF source de cette version |
| 79–142 | Signature Ed25519 de la chaîne ASCII `EG/MAN/1` suivie des octets 0 à 78 |

Les nombres utilisent l’ordre big-endian, les UUID commencent par leurs 64 bits
de poids fort. L’empreinte F-11 conserve sa dérivation historique par version
source et UUID de copie. Le PDF ne porte aucun nom de destinataire dans le sceau.

AES-256-GCM chiffre ces 143 octets. La donnée associée est la séquence des
33 premiers octets. La trame de 173 octets contient successivement la longueur
du manifeste signé (uint16, 143), le nonce aléatoire de 12 octets, les 143 octets
chiffrés et le tag de 16 octets. Un nouvel UUID est alloué avant chaque création
de copie. Une publication répétée renvoie les copies persistées sans les
rechiffrer. La création d’un nouveau sceau exige toujours un nouvel UUID de copie.

La clé de marquage de l’établissement et de la version active alimente deux
dérivations HKDF-SHA-256 de 32 octets. Le sel est SHA-256 de `ExamGuard/HKDF/v1`.
Le contexte concatène le domaine, l’UUID de session et l’UUID de copie. Chaque
champ commence par son type sur un octet (1 pour le texte, 2 pour un UUID)
puis sa longueur sur quatre octets. Les domaines sont `EG/st-aead/v1` pour AES
et `EG/st-pos/v1` pour le parcours.

ChaCha20 commence au compteur 1 avec un nonce de 96 bits nul et une clé dédiée
par copie. Les tirages uint32 big-endian hors du plus grand multiple de la borne
inférieur ou égal à 2^32 sont rejetés. Fisher-Yates progresse de gauche à droite.
À l’étape i, la position tirée appartient à [i, 196608[. Le calcul s’arrête
une fois les 1 384 premières positions fixées. Les pixels se suivent ligne par
ligne en ordre RVB. Les bits de la trame sont lus du poids fort au poids faible.
Un désaccord de parité modifie la composante de +1 ou −1 par tirage indépendant,
avec une seule direction possible aux bornes. Le taux de placement vaut 0,704 %.

## Vérification par un auditeur

```sh
curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/pdf" \
  --data-binary @copie.pdf "$API/t/$TENANT/exam-copies/verify-seal"

curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: image/png" \
  --data-binary @sceau.png "$API/t/$TENANT/exam-copies/verify-seal?sessionId=$SESSION"
```

Le PDF est limité à 20 Mio et 50 pages, le PNG à 10 Mio et 256 × 256 pixels
RVB. Pour le PDF, le serveur cherche le bandeau puis, en son absence, un texte
normalisé associé à une seule version publiée. Un conflit détecté entraîne
l’abstention. Pour un sceau isolé, l’auditeur précise la session, puis la base
limite la recherche aux copies publiées de cette session dans son établissement.

Le serveur essaie au maximum 50 copies. Il vérifie la longueur, le tag GCM, la
signature du manifeste, les deux UUID, le condensé source, l’empreinte attendue et
la preuve détachée enregistrée. Une empreinte lisible contradictoire, une ambiguïté
ou un sceau non reconnu donnent `INDETERMINATE`. Les étapes cryptographiques
intermédiaires ne figurent pas dans la réponse. L’action `SEAL_CHECKED` est auditée.

`MANIFEST_VALID` fournit les identifiants de session et de copie et l’heure
d’émission. Il valide les champs signés du manifeste. Seule la comparaison du
fichier complet via `/verify?copyId=...` contrôle son intégrité binaire.
Une transplantation peut rester invisible si les autres marques sont absentes.
Aucun résultat ne désigne l’auteur d’une fuite.

Le lecteur PDF attend une seule image directe DeviceRGB Flate de cette taille
sur la dernière page. Une deuxième image de même format peut empêcher la
publication ou la lecture. Un scan, une recompression JPEG ou une conversion
colorimétrique peuvent détruire les bits. Le rapport combiné F-16/F-20 et les
quotas d’investigation restent en dehors de cette livraison.

## Rejouer les tests avec Java 25

```powershell
.\mvnw.cmd clean verify "-Dexamguard.seal.evaluate=true" "-Dexamguard.watermark.evaluate=true"
```

Le fichier de mesures est écrit dans `backend/examguard-marking/target/seal-bench.csv`.
Pour les tests de base, utiliser une instance PostgreSQL locale jetable initialisée
avec les migrations 001 et 002, et ajouter les propriétés Maven
`examguard.test.jdbcUrl` et `examguard.iam.test.jdbcUrl`. Sans ces propriétés,
les trois tests PostgreSQL sont ignorés.

## Campagne locale du 7 décembre 2026

Java 25, PostgreSQL 18, bancs F-10 et F-08 activés. Les 159 tests Maven
ont réussi sans exclusion. Les mesures suivantes décrivent cette exécution.
Les clés, nonces et choix de signe sont aléatoires et les valeurs varient
légèrement entre les exécutions.

- Extraction réussie sur 100 PDF synthétiques de deux pages et sur 200 PNG
  sérialisés. Les 200 inversions d’un bit porteur ont toutes été rejetées.
  Les 200 supports vierges n’ont donné aucune authentification valide.
- Les 10 000 chiffrements sous la même clé de test ont produit 10 000 nonces
  distincts. Les dix copies du test de séparation ont des cartes de changements,
  des parcours et des clés de chiffrement distincts.
- PSNR minimal de 72,328 dB et au plus 748 composantes réellement modifiées
  sur 196 608. Un bit sans rapport avec la charge peut changer sans empêcher
  l’extraction du manifeste.

### Discrétion statistique du sceau

Le premier banc sur la texture uniforme donnait une AUC de 0,57633 pour les
paires voisines. Cinq textures ont ensuite été comparées sur 120 variantes de
développement par texture (graines 350000 à 350119). La texture retenue additionne
trois tirages uniformes de 3, 3 et 2 bits issus d’un même octet, puis soustrait 8.
Le grain varie de −8 à +9 et les valeurs extrêmes sont moins fréquentes.
Ce changement s’applique à la création du support avant insertion. Le format de
trame, le parcours ChaCha20 et le LSB matching restent inchangés.

Le contrôle final compare l’ancienne et la nouvelle texture avec les mêmes
graines de calibration (720000 à 720099) et de test (840000 à 840199), distinctes
du lot de développement. Pour chaque texture, les 200 supports de test sont chacun
mesurés avant et après insertion. Les signatures, nonces et changements de signe
varient selon l’exécution. Pour reproduire le contrôle de référence, conserver
le nouveau banc et utiliser la version initiale de `SealArtwork.java`.

Les trois scores sont calculés sur un histogramme RVB commun. Ils prennent
l’opposé du déséquilibre absolu pair/impair, de la somme des écarts quadratiques
normalisés par paire (2k, 2k+1) ou de la somme des valeurs absolues des différences
secondes entre classes successives. Le seuil est le 95e plus petit score parmi
100 supports vierges de calibration. Les intervalles à 95 % proviennent de 1 000
rééchantillonnages bootstrap par paires. Les faux positifs concernent ici la
présence statistique d’un message. Les 200 sceaux vierges ont tous été rejetés
par la vérification du manifeste.

| Détecteur | AUC initiale sur le lot de contrôle | Nouvelle AUC | IC à 95 % de la nouvelle AUC | Faux positifs | Vrais positifs |
|---|---:|---:|---:|---:|---:|
| Parité globale | 0,50158 | 0,50116 | 0,49019–0,51234 | 13/200 | 17/200 |
| Paires voisines | 0,57288 | 0,50273 | 0,49645–0,50865 | 10/200 | 10/200 |
| Irrégularité de l’histogramme | 0,53310 | 0,50248 | 0,49461–0,51125 | 17/200 | 20/200 |

Une valeur proche de 0,5 indique que le score distingue peu les deux groupes
sur cet échantillon. Ces variantes utilisent toutes le même motif graphique.
La mesure ne démontre pas l’indétectabilité face à d’autres tests ou sur des
illustrations institutionnelles différentes.

### Recette HTTPS sur WildFly 42 local

Le parcours OAuth/PKCE a utilisé un enseignant, deux responsables et un auditeur
avec PostgreSQL et des clés de test. Les deux téléchargements ont donné le bon
manifeste et la même session. Les deux rôles non autorisés ont obtenu HTTP 403.
La vérification a réussi sur un PNG extrait et après réenregistrement du PDF.
La transplantation entre les deux copies dont les empreintes sont lisibles a
donné `INDETERMINATE`. Après ajout d’un rectangle hors sceau, le manifeste est
resté valide et la vérification du PDF complet a donné `HASH_MISMATCH`.
PDFBox a signalé que la libération explicite des tampons mappés était indisponible
sur cette JVM. Le test HTTPS local avec certificat de développement ne valide
pas la configuration TLS du déploiement de production.
