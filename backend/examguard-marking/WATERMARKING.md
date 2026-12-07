# Watermarking d'examen — F-10 / annexe A.2

## Fonctionnement

Le filigrane est commun aux exemplaires de la même **session d'examen**. Il ne
désigne pas un responsable. Le fingerprinting existant reste propre à chaque
copie. L'API de distribution persistante appelle le watermarking après le
fingerprinting, avant de calculer le SHA-256, de signer et de chiffrer le PDF final.
Elle revérifie les deux marques avant validation.

| Classe | Rôle |
|---|---|
| `WatermarkCode` | HMAC pseudonyme de 32 bits + CRC-16/CCITT-FALSE (48 bits). |
| `ExamWatermark` | Insertion et détection aveugle sur un bandeau recadré en niveaux de gris. |
| `PdfWatermark` | Bandeau de 1600 × 192 px sur chaque page, mention visible, extraction et vérification après sérialisation. |

### Paramètres interopérables v1

- La clé de marquage est dérivée de la clé persistante déjà utilisée par la
  distribution, séparée par établissement et version de clé. Aucune nouvelle
  clé ni migration SQL n'est nécessaire.
- Les deux domaines HKDF sont `EG/wm-id/v1` et `EG/wm-pos/v1`. Sel :
  SHA-256 de `ExamGuard/HKDF/v1`. Info : octet type 1, longueur uint32
  big-endian, domaine UTF-8. Sortie : 32 octets.
- Identifiant : quatre premiers octets de HMAC-SHA-256 sur l'UUID de la
  session (16 octets, big-endian), suivis de CRC-16/CCITT-FALSE, init FFFF.
- DWT de Haar orthonormale à un niveau : LL 800 × 96. 1 200 blocs 8 × 8.
  Modification du coefficient DCT orthonormal (ligne 3, colonne 2, indices
  à partir de zéro) par QIM, pas 40. L'implémentation projette sur cette seule
  base et applique sa variation inverse : équivalent mathématiquement à
  modifier un seul coefficient après DWT/DCT complète.
- Permutation Fisher-Yates de la liste des blocs en ordre ligne-colonne, avec
  tirages uint32 big-endian à partir du flux HMAC-SHA-256(Kwm,pos, compteur
  uint64 big-endian commençant à zéro). Le tirage hors du plus grand multiple
  de la borne inférieur ou égal à 2^32 est rejeté. Les bits sont lus du poids
  fort au poids faible, répétés 25 fois ; décision par vote majoritaire.
- Le bandeau est incorporé en DeviceGray 8 bits / FlateDecode, sans gamma
  intermédiaire. Le chemin grayscale de LosslessFactory de PDFBox convertit
  les échantillons via getRGB(), ce qui peut dégrader la QIM : on encode donc
  les octets directement et on relit chaque bandeau du PDF sauvegardé.

Le bandeau générique ExamGuard/SUP'COM et le pied de page visible
« Exemplaire individualisé – diffusion restreinte » sont des images. Le contenu
du sujet est réduit uniformément et centré horizontalement dans la zone restante.
Une page A4 reste au format A4, avec une échelle de contenu proche de 88 %.
Les zones des liens rectangulaires simples suivent la même transformation.
Les annotations complexes, les pages tournées et les mises en page qui exigent
une réduction de plus de 30 % sont refusées. Le contrôle de la lisibilité à
l’impression reste à faire sur les sujets de l’équipe.

## Vérification

Depuis la racine, Java 25 :

```sh
./mvnw -B clean verify
./mvnw -B -pl backend/examguard-marking -am \
  -Dtest=WatermarkEvaluationTest -Dsurefire.failIfNoSpecifiedTests=false \
  -Dexamguard.watermark.evaluate=true test
```

Tests unitaires : vecteurs HMAC/CRC et permutation calculés indépendamment en
Python, corruption bit à bit, isolation des clés, examen différent, coexistence
des deux marques, PDF sérialisé, page isolée et abstention si marques
contradictoires. Le test de distribution vérifie aussi la preuve, le chiffrement
et la détection après réouverture du magasin de clés.

### Banc synthétique du 7 décembre 2026

20 variantes du bandeau générique, texturées par modulation sinusoïdale
déterministe. 1 000 variantes non marquées du même générateur.

Les moyennes comparent chaque image ramenée à 1600 × 192 au bandeau
d’origine non marqué. Les seuils d’imperceptibilité concernent la ligne intacte.

| Transformation | Identifications correctes | BER moyenne | PSNR moyen (dB) | SSIM moyen |
|---|---:|---:|---:|---:|
| Intact | 20/20 | 0 | 49,52 | 0,98998 |
| JPEG Q70 | 20/20 | 0 | 40,31 | 0,98521 |
| Échelle 50 % | 20/20 | 0 | 25,52 | 0,92135 |
| Échelle 200 % | 20/20 | 0 | 33,34 | 0,97980 |
| Bruit gaussien σ = 3 | 20/20 | 0 | 38,21 | 0,88586 |
| Conversion PNG | 20/20 | 0 | 49,52 | 0,98998 |

PSNR minimal **48,83 dB**, SSIM minimal **0,98820** (moyenne par fenêtres
8 × 8). Aucun des 1 000 bandeaux non marqués ne produit de CRC valide ou de
correspondance avec les codes inscrits dans le banc.

Il s'agit d'une **évaluation synthétique**, pas d'une certification de
robustesse générale : variations des véritables bandeaux, captures, scan,
impression, recadrages imprécis, collusion et autres attaques restent à mesurer
sur le corpus de recette de l'équipe.

## Détection et limites

`ExamWatermark.detect(image, key)` reçoit un bandeau déjà recadré, puis le
normalise. `PdfWatermark.detect(pdf, key)` détecte les images directes de
1600 × 192 px réellement invoquées par les pages. Il ne rend pas tout le PDF
en mémoire et borne le nombre de candidats par page. La détection dans des
formulaires imbriqués ou après aplatissement du PDF n'est pas implémentée ;
le recadrage image constitue alors un parcours distinct.

### Recherche réservée à l’auditeur

La distribution persistante expose `POST /api/t/{tenant}/exam-copies/identify-exam`.
Le corps contient soit le PDF brut (20 Mio, 50 pages au maximum), soit une
image PNG ou JPEG du bandeau recadré (10 Mio au maximum). Le lecteur vérifie
les dimensions avant décodage, de 400 × 48 à 6400 × 768, avec une tolérance
de 2 % sur le rapport largeur/hauteur. Une photo de page entière nécessite
un recadrage préalable.

```sh
curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/pdf' \
  --data-binary @copie.pdf "$API/t/$TENANT/exam-copies/identify-exam"
```

Le service vérifie le CRC, puis recalcule le HMAC des sessions publiées de
l’établissement avec la version de clé de chaque distribution. Une correspondance
unique donne `WATERMARK_HINT`, `sessionId` et `agreement`. Ce dernier champ
mesure la fraction des 1 200 votes en accord avec la décision majoritaire,
au minimum sur les bandeaux reconnus. Il ne mesure aucune probabilité de culpabilité.
Le résultat porte uniquement sur l’examen. Il ne contient ni nom ni identifiant
de copie. Un bandeau valide peut être transplanté sur un autre PDF.

Une absence de correspondance, un conflit détecté ou une collision donne
`INDETERMINATE`. La recherche reste bornée à 4 096 couples session/version
de clé et huit versions de clé par établissement. Si une limite est dépassée,
elle s’abstient sans choisir dans une liste tronquée. Pour des volumes plus élevés,
prévoir un index des pseudonymes. L’événement `EXAM_WATERMARK_CHECKED` est
journalisé. Le contrat de `/identify` reste inchangé. Le rapprochement des
quatre preuves, le quota et le rapport complet relèvent de F-16 et F-20.

### Recette locale du 7 décembre 2026

- Java 25, PostgreSQL 18, migrations 001 et 002, banc de robustesse activé.
  Les 152 tests Maven ont réussi sans exclusion. La suite couvre notamment le
  rendu A4, la conservation exacte des pixels du bandeau après sérialisation,
  le cloisonnement, une page isolée et la lecture après rotation de clé.
- WildFly 42 local, IAM et API déployés en HTTPS sur la boucle locale avec
  certificat de test. Quatre connexions OAuth/PKCE, une création de session,
  un dépôt de sujet fictif, deux téléchargements distincts. L’auditeur retrouve
  la même session et deux copies différentes. Le PNG et le JPEG Q70 extraits du
  bandeau donnent la même session. L’original sans marque donne `INDETERMINATE`.
  L’enseignant reçoit HTTP 403 sur la recherche. PDFBox a signalé dans le journal
  que la libération explicite des tampons mappés était indisponible sous cette JVM.
  Les requêtes ont abouti. Cette recette ne valide pas le déploiement de production.
- Essai indépendant du filigrane sur les [Quiz 1 de MIT OpenCourseWare](https://ocw.mit.edu/courses/6-858-computer-systems-security-fall-2014/pages/exams/)
  de 2009, 2012, 2013 et 2014. Les 16, 12, 14 et 16 pages ont passé la relecture
  du bandeau, soit 58 sur 58. La chaîne complète refuse ces quatre originaux
  au contrôle de structure du fingerprinting, avant insertion du filigrane.
  Aucun contrôle n’a été désactivé. Aucun sujet tiers n’est livré.
- Les PDF historiques et le parcours de démonstration en mémoire restent inchangés.
  Le sceau stéganographique et la revue indépendante relèvent de travaux séparés.
