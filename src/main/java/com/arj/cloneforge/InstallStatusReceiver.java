package com.arj.cloneforge;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;

import org.json.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Receives PackageInstaller session results. On success it finalizes the
 * pending clone into the registry, so the record exists even if the main
 * activity was not in the foreground when installation finished.
 *
 * <p>This receiver is not exported in the manifest and additionally only
 * accepts the exact session action it was committed with, so another app
 * cannot spoof an install result. The result it forwards to the activity
 * is package-scoped and guarded by a signature-level permission, which
 * also protects the activity's dynamically registered receiver on
 * Android versions before RECEIVER_NOT_EXPORTED existed.
 *
 * <p>Registry and preference writes run on a background thread via
 * goAsync(): onReceive itself runs on the main thread, and finalizing a
 * clone involves file I/O with fsync.
 */
public class InstallStatusReceiver extends BroadcastReceiver {
    static final String ACTION_RESULT = "com.arj.cloneforge.INSTALL_RESULT";
    static final String ACTION_SESSION = ACTION_RESULT + ".SESSION";
    static final String PERMISSION = "com.arj.cloneforge.permission.INSTALL_RESULT";
    static final String PREFS = "cloneforge_install";
    static final String KEY_PENDING = "pending_clone_json";
    private static final String KEY_PENDING_PREFIX = "pending_clone_json_";

    static String pendingKey(String clonePackage) {
        return KEY_PENDING_PREFIX + clonePackage;
    }
    // Clone packages with an install live in THIS process. The set is
    // static, so it survives activity recreation but dies with the
    // process: after a restart no entry exists, which is exactly how
    // orphan recovery tells a genuinely in-flight install (never
    // cleared or overwritten) from a leftover record whose result can
    // no longer arrive. MainActivity marks a package when it writes
    // the pending record; a definitive result for that package's own
    // session clears the mark.
    /**
     * Serializes every pending-record/icon mutation in this process:
     * the receiver's finalize/clear, a build's save/record-session/
     * pre-commit clear, orphan clear, and promotion. Without it a
     * stale session result could land between a new build writing its
     * staged icon and committing its pending record, delete that
     * icon, and clear the new build's live mark; and promotion could
     * delete a newer build's staged icon after finalizing the old
     * record. Reentrant, so nested calls on one thread are safe.
     */
    static final Object PENDING_LOCK = new Object();

    private static final Set<String> LIVE_PENDING =
            Collections.synchronizedSet(new HashSet<String>());

    static void markLivePending(String clonePackage) {
        if (clonePackage != null && clonePackage.length() > 0) {
            LIVE_PENDING.add(clonePackage);
        }
    }

    static void clearLivePending(String clonePackage) {
        if (clonePackage != null) LIVE_PENDING.remove(clonePackage);
    }

    static boolean isLivePending(String clonePackage) {
        return clonePackage != null && LIVE_PENDING.contains(clonePackage);
    }

    static final String KEY_LAST_STATUS = "last_status";
    static final String KEY_LAST_MESSAGE = "last_message";
    static final String KEY_LAST_PACKAGE = "last_package";

    @Override
    public void onReceive(Context context, Intent intent) {
        // Only the PackageInstaller session callback may drive this
        // receiver; anything else is ignored, exported or not.
        if (intent == null || !ACTION_SESSION.equals(intent.getAction())) return;
        final Context appContext = context.getApplicationContext();
        final int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS,
                PackageInstaller.STATUS_FAILURE);
        String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        final String pkg = intent.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME);
        // Session identity for correlating this result with the pending
        // record it belongs to; -1 when the system does not supply it.
        final int sessionId = intent.getIntExtra(
                PackageInstaller.EXTRA_SESSION_ID, -1);

        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = (Intent) intent.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm == null) {
                // No confirmation intent: reporting nothing left the
                // activity believing a build was still running forever.
                finishAsync(appContext, PackageInstaller.STATUS_FAILURE,
                        "Could not open the system install confirmation.",
                        pkg, sessionId);
                return;
            }
            // The install is live in this process now, even if the
            // process was restarted to deliver this confirmation:
            // orphan recovery must not offer to clear its record.
            markLivePending(pkg);
            confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            try {
                context.startActivity(confirm);
            } catch (Exception e) {
                finishAsync(appContext, PackageInstaller.STATUS_FAILURE,
                        "Could not open the system install confirmation.",
                        pkg, sessionId);
            }
            return;
        }

        if (message == null || message.length() == 0) {
            message = status == PackageInstaller.STATUS_SUCCESS
                    ? "Installation completed."
                    : describe(status);
        }
        finishAsync(appContext, status, message, pkg, sessionId);
    }

    /** Records/finalizes off the main thread, then notifies the activity. */
    private void finishAsync(final Context context, final int status,
                             final String message, final String pkg,
                             final int sessionId) {
        final PendingResult pending = goAsync();
        Thread worker = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    try {
                      synchronized (PENDING_LOCK) {
                        record(context, status, message, pkg);
                        if (status == PackageInstaller.STATUS_SUCCESS) {
                            finalizePendingClone(context, pkg, sessionId);
                        } else if (pkg != null && pkg.length() > 0) {
                            // Definitive failure for this clone only;
                            // other clones' pending records stay intact,
                            // and so does a newer pending record for the
                            // same package whose session is not this one
                            // (a stale result must not delete the record
                            // of the build that replaced an orphan).
                            clearPendingIfSessionMatches(context, pkg,
                                    sessionId);
                        }
                        if (pkg != null && pkg.length() > 0
                                && !pendingBelongsToOtherSession(
                                        context, pkg, sessionId)) {
                            // This package's install is resolved in this
                            // process; a proven other-session record
                            // keeps its live mark.
                            clearLivePending(pkg);
                        }
                      }
                    } catch (Exception ignored) {
                        // The UI must still learn the result below, or it
                        // waits forever for a build that already ended.
                    }
                    notifyUi(context, status, message, pkg, sessionId);
                } finally {
                    if (pending != null) pending.finish();
                }
            }
        }, "cloneforge-install-result");
        worker.start();
    }

    static String describe(int status) {
        switch (status) {
            case PackageInstaller.STATUS_SUCCESS:
                return "Installation completed.";
            case PackageInstaller.STATUS_FAILURE_ABORTED:
                return "Installation was cancelled.";
            case PackageInstaller.STATUS_FAILURE_BLOCKED:
                return "Installation was blocked by the system or a device policy.";
            case PackageInstaller.STATUS_FAILURE_CONFLICT:
                return "Installation conflicted with an existing package or signature.";
            case PackageInstaller.STATUS_FAILURE_INCOMPATIBLE:
                return "The package is incompatible with this device.";
            case PackageInstaller.STATUS_FAILURE_INVALID:
                return "The package file is invalid or corrupted.";
            case PackageInstaller.STATUS_FAILURE_STORAGE:
                return "Not enough storage space to install.";
            default:
                return "Installation failed (status " + status + ").";
        }
    }

    private void record(Context context, int status, String message, String pkg) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        // commit(), not apply(): this already runs off the main thread, and
        // the process may be killed as soon as the broadcast returns.
        prefs.edit()
                .putInt(KEY_LAST_STATUS, status)
                .putString(KEY_LAST_MESSAGE, message)
                .putString(KEY_LAST_PACKAGE, pkg == null ? "" : pkg)
                .commit();
    }

    private void notifyUi(Context context, int status, String message,
                          String pkg, int sessionId) {
        Intent out = new Intent(ACTION_RESULT);
        out.setPackage(context.getPackageName());
        out.putExtra(PackageInstaller.EXTRA_STATUS, status);
        out.putExtra(PackageInstaller.EXTRA_STATUS_MESSAGE, message);
        out.putExtra(PackageInstaller.EXTRA_PACKAGE_NAME, pkg);
        // Session identity, so the activity can tell this result from
        // a stale result for the same clone package (for example an
        // abandoned orphan session resolving after a rebuild of the
        // same package committed): package-only correlation let the
        // stale result close/clear the new build's editor state.
        out.putExtra(PackageInstaller.EXTRA_SESSION_ID, sessionId);
        // Signature permission: only this app (same signing key) can send
        // to or receive this broadcast, on every Android version.
        context.sendBroadcast(out, PERMISSION);
    }

    /**
     * Registers the pending clone after its install landed. Also used
     * by orphan recovery when the installed package proves the pending
     * install landed but its result never arrived (restart during
     * confirmation); {@code resultSessionId} is then the pending
     * record's own session id, or -1 when unknown.
     */
    static void finalizePendingClone(Context context,
                                     String installedPackage,
                                     int resultSessionId) {
      synchronized (PENDING_LOCK) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String pendingKey = null;
        String json = null;
        if (installedPackage != null && installedPackage.length() > 0) {
            pendingKey = pendingKey(installedPackage);
            json = prefs.getString(pendingKey, null);
        }
        if (json == null) {
            // Legacy single slot, or an unknown package with exactly one
            // pending record: only then is the match unambiguous.
            java.util.Map<String, ?> all = prefs.getAll();
            String onlyKey = null;
            String onlyJson = null;
            int pendingCount = 0;
            for (java.util.Map.Entry<String, ?> entry : all.entrySet()) {
                String key = entry.getKey();
                if ((KEY_PENDING.equals(key)
                        || key.startsWith(KEY_PENDING_PREFIX))
                        && entry.getValue() instanceof String) {
                    pendingCount++;
                    onlyKey = key;
                    onlyJson = (String) entry.getValue();
                }
            }
            if (pendingCount != 1) return;
            pendingKey = onlyKey;
            json = onlyJson;
        }
        final String usedKey = pendingKey;
        Registry.Entry e;
        try {
            JSONObject o = new JSONObject(json);
            if (sessionMismatch(o.optInt("pendingSessionId", 0),
                    resultSessionId)) {
                // A stale session's success must not register (or, if
                // invalid, drop) a newer build's pending record that
                // replaced an orphaned one for the same package.
                return;
            }
            e = new Registry.Entry();
            e.originalPackage = o.optString("originalPackage", "");
            e.clonePackage = o.optString("clonePackage", "");
            e.label = Ui.trim(o.optString("label", ""), 80);
            e.versionName = Ui.trim(o.optString("versionName", ""), 64);
            e.versionCode = o.optLong("versionCode", 0L);
            e.createdAt = o.optLong("createdAt", System.currentTimeMillis());
            e.harden = o.optBoolean("harden", false);
            e.customIcon = o.optBoolean("customIcon", false);
            e.source = "file".equals(o.optString("source", "installed"))
                    ? "file" : "installed";
            org.json.JSONArray rp = o.optJSONArray("removedPermissions");
            List<String> removed = new ArrayList<String>();
            if (rp != null) {
                // Filter, never throw: the clone is already installed, so
                // one overlong/unusual permission name (or more than the
                // registry cap) must not silently drop its whole record.
                // Registry.sanitize applies the same bounds on upsert.
                for (int i = 0; i < rp.length()
                        && removed.size() < Registry.MAX_REMOVED_PERMISSIONS; i++) {
                    String p = rp.optString(i, "");
                    if (p.length() == 0
                            || p.length() > Registry.MAX_PERMISSION_CHARS
                            || !p.matches("^[A-Za-z0-9_.]+$")) {
                        continue;
                    }
                    if (!removed.contains(p)) removed.add(p);
                }
            }
            e.removedPermissions = removed;
            if (!Registry.isValidPackage(e.originalPackage)
                    || !Registry.isValidPackage(e.clonePackage)
                    || e.originalPackage.equals(e.clonePackage)
                    || e.versionCode < 0 || e.createdAt < 0) {
                throw new IllegalArgumentException("pending clone fields");
            }
        } catch (Exception invalid) {
            // Definitively unusable record: drop it so it cannot be
            // applied to some later, unrelated install.
            prefs.edit().remove(usedKey).commit();
            return;
        }
        if (installedPackage != null && installedPackage.length() > 0
                && !installedPackage.equals(e.clonePackage)) {
            // Another clone's pending record: keep it for its own
            // install result instead of discarding it here.
            return;
        }
        try {
            Registry registry = new Registry(context);
            registry.load();
            registry.upsert(e);
            applyPendingIcon(context, e);
            // Remove the pending record only after it is safely stored;
            // on a transient I/O failure it stays for a later retry
            // instead of being lost with the clone already installed.
            prefs.edit().remove(usedKey).commit();
        } catch (Exception ignored) {
            // The clone is installed; the pending record is kept, and the
            // user can also re-add the record by rebuilding.
        }
      }
    }

    /**
     * True when a result provably belongs to a different session than
     * the pending record. A pending session id below zero means the
     * record was written but its session was not committed yet, so no
     * result can belong to it. Zero (legacy record) or an unknown
     * result session id proves nothing and keeps the old behaviour.
     */
    static boolean sessionMismatch(int pendingSessionId,
                                   int resultSessionId) {
        if (resultSessionId <= 0 || pendingSessionId == 0) return false;
        return pendingSessionId < 0
                || pendingSessionId != resultSessionId;
    }

    /** The pending record JSON for a clone package, or null. */
    static JSONObject readPendingJson(Context context,
                                      String clonePackage) {
        if (clonePackage == null || clonePackage.length() == 0) {
            return null;
        }
        String json = context.getSharedPreferences(PREFS,
                Context.MODE_PRIVATE).getString(
                        pendingKey(clonePackage), null);
        if (json == null) {
            // Legacy single slot: only when it names this package.
            json = context.getSharedPreferences(PREFS,
                    Context.MODE_PRIVATE).getString(KEY_PENDING, null);
            if (json != null) {
                try {
                    if (!clonePackage.equals(new JSONObject(json)
                            .optString("clonePackage", ""))) {
                        return null;
                    }
                } catch (Exception invalid) {
                    return null;
                }
            }
        }
        if (json == null) return null;
        try {
            return new JSONObject(json);
        } catch (Exception invalid) {
            return null;
        }
    }

    /** Every clone package with a pending record, legacy slot included. */
    static List<String> pendingPackages(Context context) {
        List<String> packages = new ArrayList<String>();
        java.util.Map<String, ?> all = context.getSharedPreferences(
                PREFS, Context.MODE_PRIVATE).getAll();
        for (java.util.Map.Entry<String, ?> entry : all.entrySet()) {
            String key = entry.getKey();
            if (key.startsWith(KEY_PENDING_PREFIX)
                    && entry.getValue() instanceof String) {
                String pkg = key.substring(KEY_PENDING_PREFIX.length());
                if (Registry.isValidPackage(pkg)
                        && !packages.contains(pkg)) {
                    packages.add(pkg);
                }
            } else if (KEY_PENDING.equals(key)
                    && entry.getValue() instanceof String) {
                try {
                    String pkg = new JSONObject(
                            (String) entry.getValue())
                            .optString("clonePackage", "");
                    if (Registry.isValidPackage(pkg)
                            && !packages.contains(pkg)) {
                        packages.add(pkg);
                    }
                } catch (Exception invalid) {
                    // Unusable legacy record: nothing to reconcile.
                }
            }
        }
        return packages;
    }

    private static boolean pendingBelongsToOtherSession(
            Context context, String pkg, int resultSessionId) {
        JSONObject pending = readPendingJson(context, pkg);
        return pending != null && sessionMismatch(
                pending.optInt("pendingSessionId", 0), resultSessionId);
    }

    /**
     * Clears a pending record and its staged icon after a definitive
     * failure, unless the record provably belongs to a newer session
     * for the same package. Returns true when the record is gone.
     */
    private static boolean clearPendingIfSessionMatches(
            Context context, String pkg, int resultSessionId) {
        if (pendingBelongsToOtherSession(context, pkg, resultSessionId)) {
            return false;
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .remove(pendingKey(pkg)).commit();
        // Failed/cancelled install: drop only the staged icon; the
        // existing clone's stored icon and registry flag stay as they
        // were.
        deletePendingIcon(context, pkg);
        return true;
    }

    private static File iconFile(Context context, String clonePackage,
                                 boolean pending) {
        if (!Registry.isValidPackage(clonePackage)) return null;
        return new File(new File(context.getFilesDir(), "clone-icons"),
                clonePackage + (pending ? ".pending.png" : ".png"));
    }

    private static void deletePendingIcon(Context context, String pkg) {
        File pending = iconFile(context, pkg, true);
        if (pending != null) pending.delete();
    }

    /**
     * Promotes the staged custom icon only now that the install (and
     * registry write) succeeded; a reset-to-original build removes the
     * stored image at the same point. Before this, the icon was written
     * or deleted before the install outcome was known.
     */
    private static void applyPendingIcon(Context context, Registry.Entry e) {
        File stored = iconFile(context, e.clonePackage, false);
        File pending = iconFile(context, e.clonePackage, true);
        if (stored == null || pending == null) return;
        if (!e.customIcon) {
            stored.delete();
            pending.delete();
            return;
        }
        if (pending.isFile()) {
            if (!pending.renameTo(stored)) {
                stored.delete();
                pending.renameTo(stored);
            }
        }
    }
}
