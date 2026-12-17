// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Heuristic warnings about how well an APK is likely to survive cloning.
 * These are honest risk signals, not guarantees: signature checks inside
 * an app, Play licensing, and server-side attestation cannot be detected
 * from the manifest alone.
 */
public final class Compatibility {

    private Compatibility() {
    }

    /**
     * Returns English warning strings; an empty list means no known risk
     * was detected. {@code splitInstalled} says the source app is
     * installed as split APKs <em>and</em> its full split set (base plus
     * every split) is available, so the whole set will be cloned with
     * the same clone identity and installed together in one session.
     * Callers must not pass {@code true} when only the base APK is
     * available. A single file that is itself a split is reported
     * separately, with refusal guidance, regardless of this flag.
     */
    public static List<String> assess(ApkInfo info, boolean splitInstalled) {
        List<String> warnings = new ArrayList<String>();
        if (info == null) {
            warnings.add("No APK information is available.");
            return warnings;
        }
        boolean splitFile = info.splitNames != null
                && !info.splitNames.isEmpty();
        // A file that is itself a split gets the stronger, specific
        // warning below; also reporting "installed as splits" for the
        // same fact would double-warn (and double-penalise the score)
        // when a caller derives splitInstalled from splitNames.
        if (splitInstalled && !splitFile) {
            warnings.add("This app is installed as split APKs. The full "
                    + "split set (base plus every language, density, and "
                    + "native-code split) will be cloned together and "
                    + "installed together in one session, so no split is "
                    + "left out. Signature or integrity checks inside "
                    + "the app may still fail, because every part is "
                    + "signed with the clone key.");
        }
        if (splitFile) {
            warnings.add("This file declares itself as a split APK ("
                    + join(info.splitNames) + "), not a standalone app, "
                    + "so it cannot be cloned on its own. Clone the "
                    + "installed app instead (its full split set is "
                    + "cloned and installed together), or provide the "
                    + "full .apks bundle containing the base APK and "
                    + "every split.");
        }
        if (info.hasNativeCode) {
            String abis = (info.nativeAbis == null || info.nativeAbis.isEmpty())
                    ? "unknown ABIs" : join(info.nativeAbis);
            warnings.add("The app contains native code (" + abis + "). The "
                    + "clone only runs on devices matching one of those "
                    + "ABIs, and native libraries that check the package "
                    + "name or signature may refuse to work.");
            if (info.nativeAbis != null && !info.nativeAbis.isEmpty()
                    && !info.nativeAbis.contains("arm64-v8a")
                    && !info.nativeAbis.contains("x86_64")) {
                warnings.add("No 64-bit native libraries were found. Many "
                        + "current devices require 64-bit code.");
            }
        }
        if (info.permissions != null) {
            for (int i = 0; i < info.permissions.size(); i++) {
                String p = info.permissions.get(i);
                if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(p)) {
                    warnings.add("The app uses an accessibility service. "
                            + "Android may restrict accessibility for "
                            + "sideloaded clones until the user allows it "
                            + "in system settings.");
                } else if ("android.permission.BIND_DEVICE_ADMIN".equals(p)) {
                    warnings.add("The app requests device-admin rights, "
                            + "which may be blocked or limited for a clone.");
                } else if ("android.permission.SYSTEM_ALERT_WINDOW".equals(p)) {
                    warnings.add("The app draws over other apps; the clone "
                            + "needs that permission granted again manually.");
                } else if ("android.permission.REQUEST_INSTALL_PACKAGES"
                        .equals(p)) {
                    warnings.add("The app can request package installs; "
                            + "hardening removes this from the clone.");
                } else if ("android.permission.QUERY_ALL_PACKAGES".equals(p)) {
                    warnings.add("The app can see all installed packages; "
                            + "hardening removes this from the clone.");
                }
            }
            if (info.permissions.size() > 30) {
                warnings.add("The app requests " + info.permissions.size()
                        + " permissions, which increases the chance that "
                        + "some feature depends on the original identity.");
            }
        }
        if (info.label == null || info.label.length() == 0) {
            warnings.add("The launcher label is a resource reference, so "
                    + "the original name could not be read directly. Set a "
                    + "custom label to tell the clone apart.");
        }
        if (info.sizeBytes > 200L * 1024L * 1024L) {
            warnings.add("The APK is larger than 200 MB. Cloning needs at "
                    + "least twice its size in free storage.");
        }
        if (info.entryCount > 20000) {
            warnings.add("The APK contains " + info.entryCount
                    + " entries; cloning will take a while.");
        }
        warnings.add("The clone is signed with a new key, so features that "
                + "verify the original signature (some sign-in, payment, "
                + "licensing, and integrity checks) may not work.");
        return warnings;
    }

    /** Rough 0-100 score; higher means fewer detected cloning risks. */
    public static int score(ApkInfo info, boolean splitInstalled) {
        if (info == null) {
            return 0;
        }
        int score = 100;
        boolean splitFile = info.splitNames != null
                && !info.splitNames.isEmpty();
        if (splitFile) {
            // A lone split file cannot be cloned at all.
            score -= 45;
        } else if (splitInstalled) {
            // The full split set is cloned and installed together, so
            // this is only a modest extra risk (more parts must all
            // pass the app's own signature/integrity checks).
            score -= 10;
        }
        if (info.hasNativeCode) {
            score -= 15;
            if (info.nativeAbis != null && !info.nativeAbis.isEmpty()
                    && !info.nativeAbis.contains("arm64-v8a")
                    && !info.nativeAbis.contains("x86_64")) {
                score -= 15;
            }
        }
        if (info.permissions != null) {
            for (int i = 0; i < info.permissions.size(); i++) {
                String p = info.permissions.get(i);
                if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(p)
                        || "android.permission.BIND_DEVICE_ADMIN".equals(p)) {
                    score -= 10;
                } else if ("android.permission.SYSTEM_ALERT_WINDOW".equals(p)
                        || "android.permission.REQUEST_INSTALL_PACKAGES"
                                .equals(p)
                        || "android.permission.QUERY_ALL_PACKAGES".equals(p)) {
                    score -= 5;
                }
            }
            if (info.permissions.size() > 30) {
                score -= 10;
            }
        }
        if (info.sizeBytes > 200L * 1024L * 1024L) {
            score -= 5;
        }
        if (score < 5) {
            score = 5;
        }
        if (score > 100) {
            score = 100;
        }
        return score;
    }

    private static String join(List<String> values) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(values.get(i));
        }
        return sb.toString();
    }
}
