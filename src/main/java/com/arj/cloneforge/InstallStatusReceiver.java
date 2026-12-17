package com.arj.cloneforge;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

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

        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = (Intent) intent.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm != null) {
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    context.startActivity(confirm);
                } catch (Exception e) {
                    finishAsync(appContext, PackageInstaller.STATUS_FAILURE,
                            "Could not open the system install confirmation.", pkg);
                }
            }
            return;
        }

        if (message == null || message.length() == 0) {
            message = status == PackageInstaller.STATUS_SUCCESS
                    ? "Installation completed."
                    : describe(status);
        }
        finishAsync(appContext, status, message, pkg);
    }

    /** Records/finalizes off the main thread, then notifies the activity. */
    private void finishAsync(final Context context, final int status,
                             final String message, final String pkg) {
        final PendingResult pending = goAsync();
        Thread worker = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    record(context, status, message, pkg);
                    if (status == PackageInstaller.STATUS_SUCCESS) {
                        finalizePendingClone(context, pkg);
                    } else {
                        // Keep the pending record only until a definitive failure.
                        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                                .edit().remove(KEY_PENDING).commit();
                    }
                    notifyUi(context, status, message, pkg);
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

    private void notifyUi(Context context, int status, String message, String pkg) {
        Intent out = new Intent(ACTION_RESULT);
        out.setPackage(context.getPackageName());
        out.putExtra(PackageInstaller.EXTRA_STATUS, status);
        out.putExtra(PackageInstaller.EXTRA_STATUS_MESSAGE, message);
        out.putExtra(PackageInstaller.EXTRA_PACKAGE_NAME, pkg);
        // Signature permission: only this app (same signing key) can send
        // to or receive this broadcast, on every Android version.
        context.sendBroadcast(out, PERMISSION);
    }

    private void finalizePendingClone(Context context, String installedPackage) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String json = prefs.getString(KEY_PENDING, null);
        if (json == null) return;
        Registry.Entry e;
        try {
            JSONObject o = new JSONObject(json);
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
                if (rp.length() > 200) throw new IllegalArgumentException("permissions");
                for (int i = 0; i < rp.length(); i++) {
                    String p = rp.optString(i, "");
                    if (p.length() == 0 || p.length() > 160
                            || !p.matches("^[A-Za-z0-9_.]+$")) {
                        throw new IllegalArgumentException("permission name");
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
            prefs.edit().remove(KEY_PENDING).commit();
            return;
        }
        if (installedPackage != null && installedPackage.length() > 0
                && !installedPackage.equals(e.clonePackage)) {
            prefs.edit().remove(KEY_PENDING).commit();
            return;
        }
        try {
            Registry registry = new Registry(context);
            registry.load();
            registry.upsert(e);
            // Remove the pending record only after it is safely stored;
            // on a transient I/O failure it stays for a later retry
            // instead of being lost with the clone already installed.
            prefs.edit().remove(KEY_PENDING).commit();
        } catch (Exception ignored) {
            // The clone is installed; the pending record is kept, and the
            // user can also re-add the record by rebuilding.
        }
    }
}
