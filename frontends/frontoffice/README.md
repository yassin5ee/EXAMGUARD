# Frontoffice ExamGuard

L'écran **Mes exemplaires** permet à un responsable d'examen de se connecter
sur l'IAM, de retrouver ses exemplaires attribués et de télécharger son PDF.
La liste indique la fenêtre de distribution, la disponibilité et le nombre
de téléchargements restants. Elle se met à jour après un téléchargement et
affiche l'identifiant du reçu signé enregistré par l'API.

L'écran **Publier un examen** permet à un enseignant de créer une session,
de déposer le sujet PDF et de publier un exemplaire personnalisé par responsable.
Les dates sont saisies dans le fuseau du navigateur et transmises en UTC.
La confirmation indique l'identifiant de la session et celui de chaque exemplaire.
Tant que le formulaire reste ouvert et la connexion active, une nouvelle tentative
réutilise la session et le dépôt déjà confirmés.

## Construction

Depuis la racine du dépôt, avec Node.js 22.12 ou plus récent.

```bash
npm --prefix frontends/frontoffice ci
npm --prefix frontends/frontoffice run build
```

WildFly sert `dist/` en développement. En production, publier ce répertoire ou
le contenu de l'artefact CI `frontoffice` dans la racine statique. Appliquer la
configuration WildFly pour que `/callback` charge la SPA. Le frontoffice utilise
les hôtes `api.` et `iam.` du même domaine sur le même port HTTPS.
[Configuration WildFly](../../deploy/README.md) · [Déploiement](../../deploy/PROD.md)

## Connexion en développement

Dans le registre de clients IAM, inscrire l'origine HTTPS réellement utilisée.
L'exemple correspond aux hôtes de développement sur le port 8443.

```properties
frontoffice-supcom = supcom https://examguard.local:8443/callback
```

Le tenant par défaut est `supcom`. La variable de construction publique
`VITE_EXAMGUARD_TENANT` permet de sélectionner un autre établissement. Son
client `frontoffice-<tenant>` doit être inscrit dans le registre IAM avec
l'URI exacte de retour. L'IAM et l'API utilisent les datasources du parcours
persistant. [Configuration PostgreSQL](../../deploy/db/README.md)

La politique du formulaire IAM autorise son origine et celle de l'URI de retour
validée pour cette demande. Le port HTTPS de développement fait partie de cette
origine.

Le navigateur garde l'état et le vérificateur PKCE dans l'onglet le temps du
passage par l'IAM, puis les consomme au retour. Le jeton d'accès reste en mémoire.
À l'expiration, après déconnexion ou après rechargement de la page, l'utilisateur
se reconnecte. Le rôle reçu de l'IAM sélectionne l'écran de l'enseignant ou du responsable.

## Recette

1. Ouvrir le frontoffice en HTTPS avec un compte enseignant.
2. Saisir l'intitulé, la matière et les dates de l'examen fictif. Pour un téléchargement immédiat, choisir une ouverture passée et une clôture future.
3. Déposer un PDF fictif non chiffré et saisir les identifiants de deux responsables actifs du même établissement.
4. Publier et relever l'identifiant attribué à chaque responsable.
5. Se reconnecter avec chaque compte responsable. Vérifier que chacun voit son propre exemplaire et que le téléchargement met à jour le quota et affiche le reçu.
