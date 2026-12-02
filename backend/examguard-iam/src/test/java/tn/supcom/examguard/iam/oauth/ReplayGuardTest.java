package tn.supcom.examguard.iam.oauth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Unicite d'usage : le seul etat que l'octroi sans etat ne peut pas eviter. */
class ReplayGuardTest {

    private static Instant soon() {
        return Instant.now().plus(Duration.ofSeconds(60));
    }

    @Test
    @DisplayName("un code ne peut etre consomme qu'une fois")
    void consumesOnlyOnce() {
        ReplayGuard guard = new ReplayGuard();
        String codeId = UUID.randomUUID().toString();

        assertTrue(guard.consume(codeId, soon()));
        assertFalse(guard.consume(codeId, soon()));
        assertEquals(1, guard.size());
    }

    @Test
    @DisplayName("deux codes distincts ne se genent pas")
    void distinctCodesAreIndependent() {
        ReplayGuard guard = new ReplayGuard();

        assertTrue(guard.consume(UUID.randomUUID().toString(), soon()));
        assertTrue(guard.consume(UUID.randomUUID().toString(), soon()));
        assertEquals(2, guard.size());
    }

    @Test
    @DisplayName("sous concurrence, un seul echange du meme code aboutit")
    void onlyOneConcurrentExchangeWins() throws Exception {
        // Le scenario reel : un attaquant qui detient un code lance plusieurs echanges
        // en parallele, en esperant qu'un test-puis-ecriture laisse passer les deux.
        // putIfAbsent est atomique, donc exactement un seul gagne.
        ReplayGuard guard = new ReplayGuard();
        String codeId = UUID.randomUUID().toString();
        Instant expiry = soon();
        int threads = 32;

        AtomicInteger winners = new AtomicInteger();
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            var tasks = IntStream.range(0, threads)
                    .<Callable<Void>>mapToObj(i -> () -> {
                        if (guard.consume(codeId, expiry)) {
                            winners.incrementAndGet();
                        }
                        return null;
                    })
                    .toList();
            for (Future<Void> future : pool.invokeAll(tasks)) {
                future.get();
            }
        }

        assertEquals(1, winners.get(), "exactement un echange doit aboutir");
        assertEquals(1, guard.size());
    }

    @Test
    @DisplayName("une entree expiree est purgee, et le registre ne grandit pas sans fin")
    void purgesExpiredEntries() {
        ReplayGuard guard = new ReplayGuard();

        // Deja expire : la purge de l'appel suivant doit l'emporter.
        guard.consume(UUID.randomUUID().toString(), Instant.now().minusSeconds(1));
        guard.consume(UUID.randomUUID().toString(), soon());

        assertEquals(1, guard.size(), "seule l'entree vivante subsiste");
    }

    @Test
    @DisplayName("un code deja expire ne peut pas etre retenu durablement")
    void expiredCodeIsNotRetained() {
        ReplayGuard guard = new ReplayGuard();
        String codeId = UUID.randomUUID().toString();

        // consume accepte -- c'est a l'endpoint de controler l'expiration avant d'appeler
        // -- mais l'entree est purgee aussitot, donc le registre reste borne meme si un
        // attaquant inonde avec des codes perimes.
        guard.consume(codeId, Instant.now().minusSeconds(1));
        guard.consume(UUID.randomUUID().toString(), soon());

        assertEquals(1, guard.size());
    }

    @Test
    @DisplayName("les entrees nulles sont refusees sans exception")
    void refusesNullQuietly() {
        ReplayGuard guard = new ReplayGuard();

        assertFalse(guard.consume(null, soon()));
        assertFalse(guard.consume(UUID.randomUUID().toString(), null));
        assertEquals(0, guard.size());
    }
}
