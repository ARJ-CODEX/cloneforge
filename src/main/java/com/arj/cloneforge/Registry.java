package com.arj.cloneforge;

import android.content.Context;

import com.arj.cloneforge.core.PackageNames;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Local clone registry. Stores metadata only — never signing keys.
 * Import/export uses strict validation and a hard size cap.
 *
 * <p>All instances in this process share one lock: the activity and the
 * install-status receiver each own a Registry, and per-instance
 * synchronization let their saves interleave on the same temp file and
 * silently overwrite each other's updates. Mutations also re-read the file
 * first when another instance changed it, and roll their in-memory state
 * back if the write fails, so memory never diverges from disk.
 *
 * <p>A corrupt registry file is preserved (renamed aside, newest few kept)
 * before the app starts empty; if it cannot be preserved, saves refuse to
 * overwrite it rather than destroy the only copy of the user's records.
 */
final class Registry {
    // The import/load cap must exceed the largest registry this app can
    // itself write, or its own export (and eventually its own registry
    // file) is rejected as oversize/corrupt: 500 entries, each with two
    // 255-char packages, an 80-char label, a 64-char version name and
    // 200 removed permissions of 160 chars, serialize to roughly 17 MB
    // of compact JSON in the worst case. 20 MB covers that bound with
    // margin; entry/field caps below still bound what is accepted.
    static final int MAX_IMPORT_BYTES = 20 * 1024 * 1024;
    static final int MAX_ENTRIES = 500;
    static final int MAX_LABEL_CHARS = 80;
    static final int MAX_VERSION_NAME_CHARS = 64;
    static final int MAX_REMOVED_PERMISSIONS = 200;
    static final int MAX_PERMISSION_CHARS = 160;
    private static final Pattern PERMISSION_PATTERN =
            Pattern.compile("^[A-Za-z0-9_.]+$");
    private static final int MAX_CORRUPT_BACKUPS = 3;
    private static final Pattern PACKAGE_PATTERN =
            Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$");
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final Object LOCK = new Object();

    static final class Entry {
        String originalPackage = "";
        String clonePackage = "";
        String label = "";
        String versionName = "";
        long versionCode;
        long createdAt;
        List<String> removedPermissions = new ArrayList<String>();
        boolean harden;
        // True when the clone was built with a user-picked icon. The
        // image itself lives in private app storage (clone-icons/),
        // never in the registry or its export.
        boolean customIcon;
        String source = "installed"; // "installed" or "file"

        Entry copy() {
            Entry e = new Entry();
            e.originalPackage = originalPackage;
            e.clonePackage = clonePackage;
            e.label = label;
            e.versionName = versionName;
            e.versionCode = versionCode;
            e.createdAt = createdAt;
            e.removedPermissions = new ArrayList<String>(removedPermissions);
            e.harden = harden;
            e.customIcon = customIcon;
            e.source = source;
            return e;
        }

        JSONObject toJson() throws JSONException {
            JSONObject o = new JSONObject();
            o.put("originalPackage", originalPackage);
            o.put("clonePackage", clonePackage);
            o.put("label", label);
            o.put("versionName", versionName);
            o.put("versionCode", versionCode);
            o.put("createdAt", createdAt);
            JSONArray rp = new JSONArray();
            for (String p : removedPermissions) rp.put(p);
            o.put("removedPermissions", rp);
            o.put("harden", harden);
            o.put("customIcon", customIcon);
            o.put("source", source);
            return o;
        }
    }

    private final File file;
    private final List<Entry> entries = new ArrayList<Entry>();
    // Stamp of the file as last read/written by this instance; -1 = unknown.
    private long loadedModified = -1L;
    private long loadedLength = -1L;
    // True when a corrupt file could not be moved aside: never overwrite it.
    private boolean corruptUnpreserved;

    Registry(Context context) {
        file = new File(context.getFilesDir(), "registry.json");
    }

    File file() { return file; }

    List<Entry> entries() {
        synchronized (LOCK) {
            List<Entry> out = new ArrayList<Entry>(entries.size());
            for (Entry e : entries) out.add(e.copy());
            return out;
        }
    }

    Entry findByClone(String clonePackage) {
        synchronized (LOCK) {
            Entry e = findLocked(clonePackage);
            return e == null ? null : e.copy();
        }
    }

    boolean isClone(String pkg) {
        synchronized (LOCK) {
            return findLocked(pkg) != null;
        }
    }

    private Entry findLocked(String clonePackage) {
        if (clonePackage == null) return null;
        for (Entry e : entries) {
            if (e.clonePackage.equals(clonePackage)) return e;
        }
        return null;
    }

    /**
     * Loads the registry, skipping the read entirely when the file has not
     * changed since this instance last saw it (the activity calls this on
     * every resume/refresh, on the main thread).
     */
    void load() {
        synchronized (LOCK) {
            loadLocked(false);
        }
    }

    private void loadLocked(boolean force) {
        if (!file.isFile()) {
            // No file means nothing corrupt is being protected: without
            // this, a once-unpreserved corrupt file that was later
            // removed blocked every save for the process lifetime.
            corruptUnpreserved = false;
            if (loadedModified != -1L || force) {
                entries.clear();
                loadedModified = -1L;
                loadedLength = -1L;
            }
            return;
        }
        long modified = file.lastModified();
        long length = file.length();
        if (!force && modified == loadedModified && length == loadedLength) return;
        try {
            String text = readAll(new FileInputStream(file), MAX_IMPORT_BYTES);
            List<Entry> parsed = parse(text);
            entries.clear();
            entries.addAll(parsed);
            loadedModified = modified;
            loadedLength = length;
            corruptUnpreserved = false;
        } catch (Exception corrupt) {
            // A corrupt registry must never crash the app, but it must also
            // never be silently overwritten by the next save: move it aside
            // for recovery first, and only then start empty.
            entries.clear();
            loadedModified = -1L;
            loadedLength = -1L;
            corruptUnpreserved = !preserveCorruptLocked();
        }
    }

    /** Renames the corrupt file aside; keeps only the newest few backups. */
    private boolean preserveCorruptLocked() {
        File parent = file.getParentFile();
        if (parent == null) return false;
        File backup = new File(parent,
                "registry.json.corrupt-" + System.currentTimeMillis());
        int suffix = 0;
        while (backup.exists()) {
            backup = new File(parent, "registry.json.corrupt-"
                    + System.currentTimeMillis() + "-" + (++suffix));
        }
        if (!file.renameTo(backup)) {
            // Rename refused: fall back to a byte copy, then remove the
            // original only once the copy is complete and synced.
            try {
                copyFileSync(file, backup);
            } catch (IOException e) {
                backup.delete();
                return false;
            }
            if (!file.delete()) return false;
        }
        pruneCorruptBackupsLocked(parent);
        return true;
    }

    private void pruneCorruptBackupsLocked(File parent) {
        File[] files = parent.listFiles();
        if (files == null) return;
        List<File> backups = new ArrayList<File>();
        for (File f : files) {
            if (f.getName().startsWith("registry.json.corrupt-")) backups.add(f);
        }
        if (backups.size() <= MAX_CORRUPT_BACKUPS) return;
        File[] sorted = backups.toArray(new File[backups.size()]);
        Arrays.sort(sorted, new Comparator<File>() {
            @Override public int compare(File a, File b) {
                return Long.compare(b.lastModified(), a.lastModified());
            }
        });
        for (int i = MAX_CORRUPT_BACKUPS; i < sorted.length; i++) {
            sorted[i].delete();
        }
    }

    private static void copyFileSync(File from, File to) throws IOException {
        InputStream in = new FileInputStream(from);
        try {
            FileOutputStream out = new FileOutputStream(to);
            try {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                out.flush();
                out.getFD().sync();
            } finally {
                out.close();
            }
        } finally {
            in.close();
        }
    }

    void save() throws IOException, JSONException {
        synchronized (LOCK) {
            saveLocked();
        }
    }

    /**
     * Writes via a synced temp file renamed over the destination, so the
     * destination is never truncated in place. If the rename is refused,
     * the old file is moved aside first and restored on failure — the
     * previous direct-write fallback truncated the only copy before
     * writing, so a crash mid-write destroyed the registry.
     */
    private void saveLocked() throws IOException, JSONException {
        if (corruptUnpreserved) {
            throw new IOException("The existing registry file is corrupt and "
                    + "could not be preserved, so it was left untouched. "
                    + "Free some storage and restart CloneForge to retry.");
        }
        File parent = file.getParentFile();
        File tmp = new File(parent, "registry.json.tmp");
        try {
            FileOutputStream out = new FileOutputStream(tmp);
            try {
                out.write(toJsonLocked().getBytes(UTF8));
                out.flush();
                out.getFD().sync();
            } finally {
                out.close();
            }
            if (tmp.renameTo(file)) {
                stampLocked();
                return;
            }
            File bak = new File(parent, "registry.json.bak");
            bak.delete();
            boolean movedAside = !file.exists() || file.renameTo(bak);
            if (movedAside && tmp.renameTo(file)) {
                bak.delete();
                stampLocked();
                return;
            }
            // Restore the previous registry; never leave a truncated file.
            if (movedAside && bak.exists() && !file.exists()) bak.renameTo(file);
            throw new IOException("Could not replace the registry file.");
        } finally {
            tmp.delete();
        }
    }

    private void stampLocked() {
        loadedModified = file.lastModified();
        loadedLength = file.length();
    }

    /** Re-reads the file if another Registry instance changed it. */
    private void refreshLocked() {
        // Mutations always re-read: a same-millisecond, same-length write
        // by another instance would defeat the stamp check, and mutations
        // run off the main thread, so the read is cheap insurance.
        loadLocked(true);
    }

    /**
     * Bounds an entry to exactly what {@link #parse} accepts, so a record
     * written by this app always loads and re-imports. Without this, one
     * overlong label/version or one permission name outside the accepted
     * charset made the whole registry file parse as corrupt on next load.
     */
    static Entry sanitize(Entry entry) {
        Entry e = entry.copy();
        e.label = Ui.trim(e.label, MAX_LABEL_CHARS);
        e.versionName = Ui.trim(e.versionName, MAX_VERSION_NAME_CHARS);
        if (e.versionCode < 0) e.versionCode = 0;
        if (e.createdAt < 0) e.createdAt = 0;
        e.source = "file".equals(e.source) ? "file" : "installed";
        List<String> removed = new ArrayList<String>();
        if (e.removedPermissions != null) {
            for (String perm : e.removedPermissions) {
                if (removed.size() >= MAX_REMOVED_PERMISSIONS) break;
                if (perm == null || perm.length() == 0
                        || perm.length() > MAX_PERMISSION_CHARS
                        || !PERMISSION_PATTERN.matcher(perm).matches()) {
                    continue;
                }
                if (!removed.contains(perm)) removed.add(perm);
            }
        }
        e.removedPermissions = removed;
        return e;
    }

    void upsert(Entry entry) throws IOException, JSONException {
        synchronized (LOCK) {
            refreshLocked();
            List<Entry> before = snapshotLocked();
            Entry clean = sanitize(entry);
            Entry existing = findLocked(clean.clonePackage);
            if (existing != null) entries.remove(existing);
            entries.add(0, clean);
            while (entries.size() > MAX_ENTRIES) entries.remove(entries.size() - 1);
            saveOrRollbackLocked(before);
        }
    }

    boolean remove(String clonePackage) throws IOException, JSONException {
        synchronized (LOCK) {
            refreshLocked();
            Entry existing = findLocked(clonePackage);
            if (existing == null) return false;
            List<Entry> before = snapshotLocked();
            entries.remove(existing);
            saveOrRollbackLocked(before);
            return true;
        }
    }

    void clear() throws IOException, JSONException {
        synchronized (LOCK) {
            // Clearing is explicit: it also discards a corrupt file the
            // user has chosen to abandon via "Clear registry".
            boolean wasUnpreserved = corruptUnpreserved;
            corruptUnpreserved = false;
            List<Entry> before = snapshotLocked();
            entries.clear();
            try {
                saveOrRollbackLocked(before);
            } catch (IOException e) {
                corruptUnpreserved = wasUnpreserved;
                throw e;
            } catch (JSONException e) {
                corruptUnpreserved = wasUnpreserved;
                throw e;
            }
        }
    }

    private List<Entry> snapshotLocked() {
        List<Entry> out = new ArrayList<Entry>(entries.size());
        for (Entry e : entries) out.add(e.copy());
        return out;
    }

    private void saveOrRollbackLocked(List<Entry> before)
            throws IOException, JSONException {
        try {
            saveLocked();
        } catch (IOException e) {
            entries.clear();
            entries.addAll(before);
            throw e;
        } catch (JSONException e) {
            entries.clear();
            entries.addAll(before);
            throw e;
        }
    }

    String toJson() throws JSONException {
        synchronized (LOCK) {
            return toJsonLocked();
        }
    }

    private String toJsonLocked() throws JSONException {
        JSONObject root = new JSONObject();
        root.put("app", "CloneForge");
        root.put("registryVersion", 1);
        JSONArray arr = new JSONArray();
        for (Entry e : entries) arr.put(e.toJson());
        root.put("clones", arr);
        return root.toString();
    }

    /** Merges imported entries (by clone package). Returns how many were accepted. */
    int importJson(String text) throws Exception {
        List<Entry> incoming = parse(text);
        synchronized (LOCK) {
            refreshLocked();
            List<Entry> before = snapshotLocked();
            int accepted = 0;
            for (Entry e : incoming) {
                Entry existing = findLocked(e.clonePackage);
                if (existing == null && entries.size() >= MAX_ENTRIES) {
                    // At capacity: skip new records, but still allow later
                    // entries that replace existing ones (the old loop
                    // broke out entirely once the cap was reached).
                    continue;
                }
                if (existing != null) entries.remove(existing);
                entries.add(e.copy());
                accepted++;
            }
            saveOrRollbackLocked(before);
            return accepted;
        }
    }

    static boolean isValidPackage(String pkg) {
        return pkg != null && pkg.length() >= 3 && pkg.length() <= 255
                && PACKAGE_PATTERN.matcher(pkg).matches();
    }

    static List<Entry> parse(String text) throws Exception {
        if (text == null || text.length() == 0) throw new IOException("Registry file is empty.");
        if (text.getBytes(UTF8).length > MAX_IMPORT_BYTES) {
            throw new IOException("Registry file is larger than 20 MB and was rejected.");
        }
        JSONObject root = new JSONObject(text);
        JSONArray arr = root.optJSONArray("clones");
        if (arr == null) throw new IOException("Missing \"clones\" array.");
        if (arr.length() > MAX_ENTRIES) {
            throw new IOException("Registry contains too many entries (max " + MAX_ENTRIES + ").");
        }
        List<Entry> out = new ArrayList<Entry>();
        Set<String> seenClones = new HashSet<String>();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) throw new IOException("Entry " + (i + 1) + " is not an object.");
            Entry e = new Entry();
            e.originalPackage = o.optString("originalPackage", "");
            e.clonePackage = o.optString("clonePackage", "");
            e.label = Ui.trim(o.optString("label", ""), MAX_LABEL_CHARS);
            e.versionName = Ui.trim(o.optString("versionName", ""), MAX_VERSION_NAME_CHARS);
            e.versionCode = o.optLong("versionCode", 0L);
            e.createdAt = o.optLong("createdAt", 0L);
            e.harden = o.optBoolean("harden", false);
            e.customIcon = o.optBoolean("customIcon", false);
            e.source = "file".equals(o.optString("source", "installed")) ? "file" : "installed";
            if (!isValidPackage(e.originalPackage) || !isValidPackage(e.clonePackage)) {
                throw new IOException("Entry " + (i + 1) + " has an invalid package name.");
            }
            String cloneError = PackageNames.validateClone(
                    e.originalPackage, e.clonePackage);
            if (cloneError != null) {
                throw new IOException("Entry " + (i + 1) + ": " + cloneError);
            }
            if (e.versionCode < 0 || e.createdAt < 0) {
                throw new IOException("Entry " + (i + 1) + " has invalid numeric fields.");
            }
            JSONArray rp = o.optJSONArray("removedPermissions");
            if (rp != null) {
                if (rp.length() > MAX_REMOVED_PERMISSIONS) throw new IOException("Entry " + (i + 1) + " lists too many permissions.");
                for (int j = 0; j < rp.length(); j++) {
                    String p = rp.optString(j, "");
                    if (p.length() == 0 || p.length() > MAX_PERMISSION_CHARS
                            || !PERMISSION_PATTERN.matcher(p).matches()) {
                        throw new IOException("Entry " + (i + 1) + " has an invalid permission name.");
                    }
                    if (!e.removedPermissions.contains(p)) e.removedPermissions.add(p);
                }
            }
            // Reject any attempt to smuggle key material through the registry.
            if (o.has("privateKey") || o.has("key") || o.has("certificate") || o.has("password")) {
                throw new IOException("Entry " + (i + 1) + " contains forbidden key fields.");
            }
            // Duplicate clone packages: the first record wins (the registry
            // is newest-first), later duplicates are dropped instead of
            // shadowing each other unpredictably.
            if (!seenClones.add(e.clonePackage)) continue;
            out.add(e);
        }
        return out;
    }

    static String readAll(InputStream in, int maxBytes) throws IOException {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int total = 0;
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) throw new IOException("File is larger than the allowed limit.");
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), UTF8);
        } finally {
            in.close();
        }
    }

    static void writeAll(OutputStream out, String text) throws IOException {
        try {
            out.write(text.getBytes(UTF8));
            out.flush();
        } finally {
            out.close();
        }
    }
}
