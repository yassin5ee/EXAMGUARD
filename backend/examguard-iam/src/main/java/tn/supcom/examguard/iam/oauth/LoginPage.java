package tn.supcom.examguard.iam.oauth;

/**
 * Le formulaire de connexion de l'etape d'autorisation.
 *
 * <p><b>Pourquoi une page servie par l'IAM, et non un formulaire dans la PWA.</b> C'est
 * le gain concret du flot a code d'autorisation sur un envoi direct d'identifiants. Le
 * mot de passe n'est saisi que sur l'origine {@code iam.examguard.…} : les deux PWA ne
 * le voient jamais, et une faille dans l'une d'elles -- un XSS, une dependance
 * compromise -- n'atteint aucun identifiant. Les PWA ne recoivent qu'un code
 * d'autorisation, deja lie a un defi PKCE qu'elles seules peuvent satisfaire.
 *
 * <p>Page volontairement minimale : aucun script, aucune ressource exterieure, aucune
 * police distante. Une page de connexion est la surface la plus exposee d'un serveur
 * d'autorisation ; chaque element qu'on y ajoute est une chose de plus a auditer.
 */
final class LoginPage {

    private LoginPage() {
        throw new AssertionError("classe utilitaire, non instanciable");
    }

    /**
     * Rend le formulaire.
     *
     * <p>Les parametres OAuth sont reportes en champs caches pour etre renvoyes au POST.
     * <b>Chacun passe par {@link #escape(String)}</b> : ce sont des valeurs de chaine de
     * requete, donc entierement sous le controle de l'appelant. Les ecrire telles quelles
     * dans le HTML donnerait un XSS reflechi sur la page de connexion du serveur
     * d'autorisation -- l'endroit ou un script injecte peut lire le mot de passe au
     * moment ou il est tape.
     *
     * @param error message a afficher, ou {@code null} au premier affichage
     */
    static String render(String clientId, String redirectUri, String state,
                         String codeChallenge, String codeChallengeMethod, String error) {
        StringBuilder html = new StringBuilder(2048);
        html.append("""
                <!doctype html>
                <html lang="fr">
                <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <title>ExamGuard - Connexion</title>
                <style>
                :root{color-scheme:light dark}
                body{font-family:system-ui,sans-serif;max-width:22rem;margin:4rem auto;padding:0 1rem}
                h1{font-size:1.25rem}
                label{display:block;margin:.75rem 0 .25rem;font-size:.875rem}
                input{width:100%;padding:.5rem;font-size:1rem;box-sizing:border-box}
                button{margin-top:1rem;width:100%;padding:.6rem;font-size:1rem;cursor:pointer}
                .error{background:#fde8e8;color:#8a1c1c;padding:.6rem;border-radius:.25rem;font-size:.875rem}
                @media (prefers-color-scheme:dark){.error{background:#4a1515;color:#ffd9d9}}
                .client{color:#666;font-size:.8125rem}
                </style>
                </head>
                <body>
                <h1>Connexion ExamGuard</h1>
                """);
        if (error != null) {
            html.append("<p class=\"error\">").append(escape(error)).append("</p>\n");
        }
        html.append("<p class=\"client\">Demande par <strong>")
                .append(escape(clientId))
                .append("</strong></p>\n")
                .append("<form method=\"post\" action=\"authorize\" autocomplete=\"off\">\n");

        hidden(html, "client_id", clientId);
        hidden(html, "redirect_uri", redirectUri);
        hidden(html, "state", state);
        hidden(html, "code_challenge", codeChallenge);
        hidden(html, "code_challenge_method", codeChallengeMethod);
        hidden(html, "response_type", "code");

        html.append("""
                <label for="u">Identifiant</label>
                <input id="u" name="username" autocapitalize="none" autocorrect="off" required>
                <label for="p">Mot de passe</label>
                <input id="p" name="password" type="password" required>
                <button type="submit">Se connecter</button>
                </form>
                </body>
                </html>
                """);
        return html.toString();
    }

    private static void hidden(StringBuilder html, String name, String value) {
        if (value == null) {
            return;
        }
        html.append("<input type=\"hidden\" name=\"").append(escape(name))
                .append("\" value=\"").append(escape(value)).append("\">\n");
    }

    /**
     * Echappement HTML des cinq caracteres qui comptent.
     *
     * <p>Les guillemets simples et doubles sont inclus parce que ces valeurs sont
     * ecrites dans des attributs : sans eux, une valeur contenant un guillemet fermerait
     * l'attribut et laisserait injecter un gestionnaire d'evenement.
     */
    static String escape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }
}
