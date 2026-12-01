package br.com.ebees.sentomaru.verifier.core;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/** Avisos de processo: a política padrão uma vez; a falta de chamador no máximo uma vez por minuto. */
public final class Notices {
    private final AtomicBoolean defaultPolicyWarned = new AtomicBoolean();
    private final AtomicLong missingCallerAt = new AtomicLong(Long.MIN_VALUE);
    private final LongSupplier nanoClock;

    public Notices() {
        this(System::nanoTime);
    }

    Notices(LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
    }

    public boolean firstDefaultPolicy() {
        return defaultPolicyWarned.compareAndSet(false, true);
    }

    public boolean missingCallerLogDue() {
        long now = nanoClock.getAsLong();
        while (true) {
            long last = missingCallerAt.get();
            if (last != Long.MIN_VALUE && now - last < 60_000_000_000L) {
                return false;
            }
            if (missingCallerAt.compareAndSet(last, now)) {
                return true;
            }
        }
    }
}
