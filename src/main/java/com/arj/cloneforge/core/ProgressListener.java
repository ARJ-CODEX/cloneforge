// CloneForge core. Copyright A.R.J. All rights reserved.
package com.arj.cloneforge.core;

/** Receives coarse progress updates (0-100) during a transformation. */
public interface ProgressListener {
    void onProgress(int percent, String message);
}
