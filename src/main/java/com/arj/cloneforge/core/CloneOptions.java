// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Options for one clone transformation.
 *
 * <p>The clone package name must have exactly the same length as the
 * original package name. This keeps every binary structure that embeds the
 * package name (manifest, resource table, dex string data) the same size,
 * so offsets inside those files stay valid.</p>
 */
public class CloneOptions {
    /** Original package name; may be null to use the manifest value. */
    public String originalPackage;
    /** New package name; required, same length as the original. */
    public String clonePackage;
    /** Custom launcher label; null or empty keeps the original label. */
    public String label;
    /** Permission names to remove from the manifest. */
    public Set<String> removePermissions;
    /** When true, also strip dangerous permissions and lock down flags. */
    public boolean harden;
    /**
     * Short badge text intended for the launcher icon. The pure-Java core
     * does not draw images (no image APIs exist on Android), so this value
     * is only validated here; drawing the badge into the custom icon
     * images below is a UI-layer job.
     */
    public String badgeText;

    /**
     * Custom launcher icon images, rendered by the UI layer (the core
     * has no image APIs and never decodes or re-encodes pictures; it
     * only validates the bytes and swaps whole icon files inside the
     * APK). {@code customIconPng} is the switch: when it is null the
     * clone keeps the original icon exactly as before and every other
     * custom-icon field is ignored.
     *
     * <p>Full-bleed square PNG used for legacy (pre-adaptive) icon
     * files and adaptive-icon background layers stored as PNG.</p>
     */
    public byte[] customIconPng;
    /**
     * Adaptive-icon foreground PNG: the artwork centred inside a
     * transparent safe-zone padding, so launcher masks do not crop it.
     * Used for adaptive foreground (and monochrome) layers stored as
     * PNG. Required when the original icon has such a layer; the core
     * refuses rather than substituting the full-bleed image, which
     * launchers would zoom and crop.
     */
    public byte[] customIconPngPadded;
    /**
     * Full-bleed square WebP, used when an original icon file is
     * WebP. The core never puts PNG bytes into a {@code .webp} entry
     * (or the reverse); a missing format refuses the custom icon with
     * guidance instead of producing a questionable clone.
     */
    public byte[] customIconWebp;
    /** Padded adaptive-foreground WebP; see {@link #customIconPngPadded}. */
    public byte[] customIconWebpPadded;
    /**
     * Full-bleed square JPEG, used when an original legacy icon or
     * adaptive background file is JPEG. There is deliberately no
     * padded JPEG field: JPEG has no transparency, so it cannot be an
     * adaptive foreground; such an original icon refuses the custom
     * icon with guidance.
     */
    public byte[] customIconJpeg;

    public CloneOptions() {
        this.removePermissions = new LinkedHashSet<String>();
        this.harden = false;
    }
}
