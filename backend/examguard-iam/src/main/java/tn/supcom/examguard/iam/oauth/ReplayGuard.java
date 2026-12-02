package tn.supcom.examguard.iam.oauth;

import jakarta.enterprise.context.ApplicationScoped;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Unicite d'usage des codes d'autorisation.
 *
 * <p><b>Il faut etre franc sur ce point, c'est la limite reelle de l'octroi sans
 * etat.</b> La RFC 6749, section 4.1.2, exige qu'un code d'autorisation ne soit
 * utilisable qu'une seule fois. Or un code sans etat est verifiable par signature, mais
 * <em>rien dans sa signature ne dit s'il a deja servi</em>. Se souvenir qu'il a servi
 * demande, par definition, de la memoire.
 *
 * <p>Alors que gagne-t-on a rendre l'octroi sans etat, si cette memoire reste
 * necessaire ? Beaucoup, et la difference est de nature :
 *
 * <table border="1">
 *   <caption>Etat requis</caption>
 *   <tr><th></th><th>Table de codes classique</th><th>Code sans etat + ce registre</th></tr>
 *   <tr><td>Ecriture a l'autorisation</td><td>oui</td><td><b>aucune</b></td></tr>
 *   <tr><td>Lecture a l'echange</td><td>indispensable</td><td>optimisation</td></tr>
 *   <tr><td>Si l'etat est perdu</td><td>le code devient <b>invalide</b></td>
 *       <td>le code reste <b>valide</b></td></tr>
 *   <tr><td>Contenu</td><td>sujet, role, client, defi, expiration</td>
 *       <td>un identifiant et une date</td></tr>
 * </table>
 *
 * <p>Autrement dit : l'autorite de la decision est dans la signature, pas dans le
 * stockage. Ce registre n'est plus la source de verite, seulement une garde. Un
 * redemarrage du serveur n'invalide aucun code en vol, et une instance qui n'aurait
 * jamais vu passer l'autorisation peut tout de meme honorer l'echange.
 *
 * <p><b>Bornes.</b> Un code vit soixante secondes : une entree ne peut donc pas etre
 * retenue plus longtemps, et le registre se vide tout seul. Un plafond dur protege
 * malgre tout contre une inondation d'echanges -- atteint, il refuse plutot que de
 * grandir, parce qu'un registre qui perd des entrees sous la charge autoriserait le
 * rejeu exactement au moment ou l'attaque a lieu.
 *
 * <p><b>Ce qui reste a faire pour plusieurs instances.</b> Ce registre est local a la
 * machine. Derriere un repartiteur sans affinite de session, deux instances ne
 * partagent rien, et un code pourrait etre echange une fois sur chacune. Les parades
 * sont connues -- registre partage, ou affinite sur le {@code client_id} -- et aucune
 * n'est en place : avec une seule instance la question ne se pose pas, et la noter
 * vaut mieux que la laisser croire resolue.
 */
@ApplicationScoped
public class ReplayGuard {

    /**
     * Nombre maximal de codes consommes retenus simultanement.
     *
     * <p>Chaque entree est un UUID et un instant, quelques dizaines d'octets. Cent mille
     * entrees representent donc quelques mebioctets, pour un debit de plus de mille
     * echanges par seconde soutenus pendant toute la duree de vie d'un code -- trois
     * ordres de grandeur au-dessus de ce que ce service verra.
     */
    public static final int MAX_ENTRIES = 100_000;

    private final Map<String, Instant> consumed = new ConcurrentHashMap<>();

    /**
     * Marque ce code comme consomme.
     *
     * <p>Operation atomique : {@code putIfAbsent} garantit qu'entre deux echanges
     * simultanes du meme code, un seul obtient {@code true}. Un test suivi d'une
     * ecriture laisserait passer les deux, et ce sont precisement deux requetes
     * concurrentes qu'un attaquant lancerait.
     *
     * @return {@code true} si le code n'avait pas encore servi et vient d'etre retenu,
     *         {@code false} s'il avait deja servi -- l'echange doit alors etre refuse
     */
    public boolean consume(String codeId, Instant expiresAt) {
        if (codeId == null || expiresAt == null) {
            return false;
        }
        purgeIfNeeded();
        if (consumed.size() >= MAX_ENTRIES && !consumed.containsKey(codeId)) {
            // Refus par defaut sous la charge : mieux vaut echouer un echange legitime
            // que d'oublier un code deja consomme.
            return false;
        }
        return consumed.putIfAbsent(codeId, expiresAt) == null;
    }

    /** @return le nombre de codes actuellement retenus. Observabilite et tests. */
    public int size() {
        return consumed.size();
    }

    /**
     * Retire les entrees expirees.
     *
     * <p>Aucune tache de fond : la purge est faite a l'occasion d'un echange. Un
     * ramasse-miettes periodique serait un fil de plus a surveiller pour une
     * structure dont toutes les entrees expirent en soixante secondes de toute facon.
     */
    private void purgeIfNeeded() {
        Instant now = Instant.now();
        consumed.values().removeIf(expiry -> !now.isBefore(expiry));
    }
}
