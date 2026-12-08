# Frontoffice ExamGuard

L'écran **Mes exemplaires** permet à un responsable d'examen de se connecter
sur l'IAM, de retrouver ses exemplaires attribués et de télécharger son PDF.
La liste indique la fenêtre de distribution, la disponibilité et le nombre
de téléchargements restants. Elle se met à jour après un téléchargement et
affiche l'identifiant du reçu signé enregistré par l'API.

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
À l'expiration, après déconnexion ou après rechargement de la page, le responsable
se reconnecte.

## Recette

1. Publier un examen fictif pour deux responsables du même établissement.
2. Ouvrir le frontoffice en HTTPS et se connecter avec l'un des deux comptes.
3. Télécharger son PDF et vérifier le nouveau quota et l'identifiant de reçu affiché.
4. Se déconnecter et répéter avec l'autre compte pour vérifier le cloisonnement.
