// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

import java.util.ArrayList;
import java.util.List;

/** Facts read from an APK file by {@link ApkTransformer#inspect}. */
public class ApkInfo {
    public String packageName;
    /** Literal manifest label, or null when the label is a resource reference. */
    public String label;
    public String versionName;
    /** SHA-256 of the whole file, lowercase hex. */
    public String sha256;
    public long versionCode;
    public long sizeBytes;
    public List<String> permissions = new ArrayList<String>();
    /** Split names declared by this APK (empty for a normal base APK). */
    public List<String> splitNames = new ArrayList<String>();
    /** Native ABIs present under lib/, for example "arm64-v8a". */
    public List<String> nativeAbis = new ArrayList<String>();
    public List<String> entryNames = new ArrayList<String>();
    public int entryCount;
    public boolean hasNativeCode;
}
