// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

/**
 * Recovery decision for a pending clone install record whose result
 * never arrived. Pure logic, no Android types, so the decision table
 * is unit-tested off-device.
 *
 * <p>A pending record is written before the PackageInstaller session
 * commits and is normally cleared by the install-result receiver on
 * success, failure, and cancellation. If the device restarts (or the
 * process dies and the system drops the session) while the install
 * confirmation is waiting, no result ever arrives: the record and its
 * staged icon would otherwise block that clone package forever,
 * because a second build of the same package must never overwrite an
 * unresolved install's record.
 *
 * <p>Every outcome fails closed. A record owned by a live install in
 * the current process is never cleared, promoted, or offered for
 * clearing. Promotion into the registry requires proof the pending
 * install actually landed (same version, updated after the record was
 * written) — the clone package merely being installed proves nothing,
 * because a rebuild starts with the previous clone already installed.
 * Clearing an orphan is only ever offered to the user for explicit
 * confirmation, and only with evidence the session is gone, was never
 * committed, is older than {@link #STALE_MS}, or predates recovery
 * bookkeeping (a legacy record with no timestamp); it is never done
 * silently from this decision.</p>
 */
public final class PendingInstallRecovery {

    /** A live install in this process owns the record: hard block. */
    public static final int BLOCK_LIVE = 1;
    /** The pending install provably landed: register the clone. */
    public static final int PROMOTE_INSTALLED = 2;
    /** Orphaned record: offer the user a confirmed clear. */
    public static final int OFFER_CLEAR_ORPHAN = 3;
    /** Young record, session may still resolve: wait for the system. */
    public static final int BLOCK_WAIT = 4;

    /** No session information (legacy record, or lookup unavailable). */
    public static final int SESSION_UNKNOWN = 0;
    /** A session id was recorded and Android no longer knows it. */
    public static final int SESSION_GONE = 1;
    /** A session id was recorded and Android still knows it. */
    public static final int SESSION_EXISTS = 2;
    /**
     * The record was written but no session id was recorded into it:
     * the build died before committing, so no install result can ever
     * arrive for it. (The session id is recorded before commit, so a
     * committed session always carries one.)
     */
    public static final int SESSION_NOT_COMMITTED = 3;

    /**
     * Age after which a non-live pending record may be offered for
     * user-confirmed clearing even if its session still exists or is
     * unknown. An install confirmation normally resolves in minutes;
     * the confirmation dialog still warns the user to check that no
     * system install prompt is waiting before clearing.
     */
    public static final long STALE_MS = 30L * 60L * 1000L;

    /**
     * Wall-clock allowance when comparing the installed package's
     * last-update time with the pending record's timestamp: both come
     * from the same device clock, but a small clock adjustment between
     * writing the record and the install landing must not lose a
     * provably landed clone.
     */
    public static final long CLOCK_SKEW_MS = 2L * 60L * 1000L;

    private PendingInstallRecovery() { }

    /**
     * @param liveInProcess a build/install for this package is live in
     *        the current process (its result will clear the record)
     * @param pendingSinceMs when the pending record was written, or
     *        0/negative for a legacy record with no timestamp
     * @param nowMs current wall-clock time
     * @param sessionState one of the SESSION_* constants
     * @param installed whether the clone package is currently installed
     * @param installedVersionCode installed clone version code, if any
     * @param pendingVersionCode version code the pending build installs
     * @param installedLastUpdateMs installed clone last-update time
     */
    public static int decide(boolean liveInProcess,
                             long pendingSinceMs,
                             long nowMs,
                             int sessionState,
                             boolean installed,
                             long installedVersionCode,
                             long pendingVersionCode,
                             long installedLastUpdateMs) {
        // The current process owns this install; its receiver clears
        // the record on every resolution. Never touch it here, however
        // old or however installed the package looks.
        if (liveInProcess) return BLOCK_LIVE;

        // Proof the pending install landed: the exact pending version
        // is installed and was updated at/after the record was written
        // (within clock skew). A previous clone installed before the
        // record, or a different version, proves nothing.
        if (pendingSinceMs > 0 && installed
                && installedVersionCode == pendingVersionCode
                && installedLastUpdateMs > 0
                && installedLastUpdateMs
                        >= pendingSinceMs - CLOCK_SKEW_MS) {
            return PROMOTE_INSTALLED;
        }

        // Definitive orphans: the recorded session no longer exists,
        // or the build died before any session was committed. No
        // result can arrive; offer a user-confirmed clear.
        if (sessionState == SESSION_GONE
                || sessionState == SESSION_NOT_COMMITTED) {
            return OFFER_CLEAR_ORPHAN;
        }

        // Legacy record without a timestamp: its age is unknowable and
        // it predates session bookkeeping, so waiting can never prove
        // anything. Offer a user-confirmed clear (never silent).
        if (pendingSinceMs <= 0) return OFFER_CLEAR_ORPHAN;

        // A future timestamp (clock moved backwards) is not stale.
        if (nowMs - pendingSinceMs >= STALE_MS) {
            return OFFER_CLEAR_ORPHAN;
        }

        // Young record whose session exists or is unknown: the system
        // confirmation may still be waiting or the install running.
        return BLOCK_WAIT;
    }
}
