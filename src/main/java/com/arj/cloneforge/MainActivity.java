package com.arj.cloneforge;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.app.AlertDialog;
import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.LauncherActivityInfo;
import android.content.pm.LauncherApps;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Insets;
import android.graphics.Matrix;
import android.graphics.Typeface;
import android.graphics.Outline;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.media.ExifInterface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.UserHandle;
import android.os.UserManager;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.DisplayCutout;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.ViewOutlineProvider;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.animation.DecelerateInterpolator;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import com.arj.cloneforge.core.ApkInfo;
import com.arj.cloneforge.core.ApkSignerV2;
import com.arj.cloneforge.core.ApkTransformer;
import com.arj.cloneforge.core.CloneOptions;
import com.arj.cloneforge.core.Compatibility;
import com.arj.cloneforge.core.PackageNames;
import com.arj.cloneforge.core.PendingInstallRecovery;
import com.arj.cloneforge.core.ProgressListener;
import com.arj.cloneforge.core.SandboxState;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.security.MessageDigest;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * CloneForge main activity. Programmatic FORGE UI (glossy black / shiny gold /
 * glossy red), fully local: no network, no shell, SAF + PackageInstaller only.
 */
public class MainActivity extends Activity {
    private static final int REQ_PICK_APK = 1001;
    private static final int REQ_EXPORT_REGISTRY = 1002;
    private static final int REQ_IMPORT_REGISTRY = 1003;
    private static final int REQ_EXTRACT = 1004;
    private static final int REQ_PROVISION = 1005;
    private static final int REQ_UNINSTALL = 1006;
    private static final int REQ_PICK_ICON = 1007;
    private static final long MAX_ICON_SOURCE_BYTES = 20L * 1024L * 1024L;
    private static final int CUSTOM_ICON_SIZE = 512;
    private static final long MAX_APK_BYTES = 1500L * 1024L * 1024L;
    private static final int MAX_RENDERED_ROWS = 200;

    private static final String[] SECTIONS = {
            "Dashboard", "Apps", "Clones", "Sandbox", "Extract", "Guide", "Support", "Settings"
    };
    private static final String[] SECTION_GLYPHS = {
            "◆", "▦", "⧉", "⬣", "⇩", "☰", "♥", "⚙"
    };
    private static final String[] SECTION_SUBS = {
            "Overview and quick actions",
            "Installed packages on this device",
            "Your registered clones",
            "Isolated managed profile",
            "Export APK and split bundles",
            "How everything works",
            "Pro, sponsor and project",
            "Motion, defaults and data"
    };

    private ExecutorService executor;
    private final Handler ui = new Handler(Looper.getMainLooper());
    // Guarded by its own monitor; completed futures prune themselves so a
    // long session does not accumulate one entry per background task.
    private final List<Future<?>> futures = new ArrayList<Future<?>>();
    private volatile boolean destroyed;
    private volatile boolean buildRunning;
    // Cache exclusion (F3): build/import/extract jobs register as cache
    // users before they touch the cache; clearing the cache registers
    // exclusively. Both registrations are atomic under cacheLock, so a
    // clear queued on the executor can never delete files of a job that
    // started after the clear was tapped (and vice versa).
    private final Object cacheLock = new Object();
    private int cacheUsers;       // guarded by cacheLock
    private boolean cacheClearing; // guarded by cacheLock
    private Boolean reducedMotionCache;
    private Set<String> installedPackages;
    private java.util.Map<String, AppItem> appsByPackage;
    private String sandboxStatusCache;
    // Sandbox state resolved on the inventory thread for rendering;
    // -1/unknown until the first load completes.
    private boolean sandboxOwnerCache;
    private boolean sandboxManagedCache;
    private boolean sandboxProvisioningCache;
    private int sandboxProfileCountCache = -1;
    // Verified presence of CloneForge inside another profile:
    // TRUE/FALSE once checked on the inventory thread, null = unknown.
    // A profile count alone never proves a CloneForge sandbox exists.
    private Boolean sandboxInOtherProfileCache;
    private int sandboxPolicyCache = DevicePolicyManager.PERMISSION_POLICY_PROMPT;
    private boolean restrictionShareCache;
    private boolean restrictionClipboardCache;
    private boolean restrictionUnknownSourcesCache;
    private SharedPreferences prefs;
    private Registry registry;
    private CloneKeyManager keyManager;

    private FrameLayout root;
    private LinearLayout mainPanel;
    private LinearLayout contentRoot;
    private ScrollView scrollView;
    private LinearLayout drawerPanel;
    private LinearLayout arjFooter;
    private boolean imeVisible;
    private View scrim;
    private TextView topTitle;
    private TextView burgerButton;
    private TextView topSub;
    private final List<View> navRows = new ArrayList<View>();
    private boolean drawerOpen;

    private String section = "Dashboard";
    private boolean detailOpen;
    private boolean editorOpen;
    private String searchQuery = "";
    private int appFilter; // 0 all, 1 user, 2 system
    private int appSort;   // 0 name, 1 size, 2 updated
    private List<AppItem> appsCache;
    private boolean appsLoading;
    // A forced reload requested while an inventory load is already
    // running (for example an install result landing mid-load) must
    // not be dropped: the running load may predate the change, so
    // one more load runs when it finishes.
    private boolean appsReloadPending;

    private EditorState editor;
    private ProgressBar editorProgress;
    private TextView editorStatus;
    private Button editorBuildButton;
    private Button editorCancelButton;
    // Latest package-name validation for the open editor, so resetting
    // the build controls after an install result never re-enables Build
    // for a package name the editor itself flagged invalid/installed.
    private boolean editorPackageValid = true;
    private ImageView editorIconPreview;
    private TextView editorIconStatus;
    private Button editorIconResetButton;
    // Per-build cancel token, replaced by every startBuild: a shared
    // flag reset by the next build revived a cancelled build whose
    // thread had not yet noticed the cancellation (and its stale UI
    // callbacks then touched the next editor/build). Only the token
    // captured by a build may cancel or finish that build.
    private volatile AtomicBoolean buildCancel = new AtomicBoolean(false);
    private volatile EditorState buildingEditor;
    // Install correlation: the editor/package/fingerprint a committed
    // install session belongs to. A result for any other clone (or
    // for an editor the user has since left, replaced, or edited)
    // must never close or rewrite the editor currently open.
    private volatile EditorState awaitingInstallEditor;
    private volatile String awaitingInstallPackage;
    private volatile String awaitingInstallFingerprint;
    // Session id of the awaiting install, recorded before commit;
    // 0 until known. A result carrying a different session id is a
    // stale session for the same package and must not clear or
    // apply to the awaiting editor.
    private volatile int awaitingInstallSessionId;
    private volatile AtomicBoolean extractCancel = new AtomicBoolean(false);
    private volatile AtomicBoolean importCancel = new AtomicBoolean(false);
    // Job generations: the cancel flags above are shared, so a cancelled
    // inspect/import/extract whose thread is still finishing must not
    // act on (or be revived by) the next job resetting the shared flag.
    // Only the latest generation may open the editor / finish an export.
    private final AtomicInteger importSeq = new AtomicInteger(0);
    private final AtomicInteger extractSeq = new AtomicInteger(0);
    private volatile boolean extractRunning;
    private AppItem pendingExtract;
    private AlertDialog progressDialog;
    // Generation of the current progress dialog. A superseded job's
    // queued update/dismiss must not rewrite or dismiss the dialog
    // of the job that replaced it.
    private int progressDialogGen;
    // Generation of the latest custom-icon pick; a slow decode must
    // not overwrite a newer pick or undo a reset to original icon.
    private final AtomicInteger iconPickSeq = new AtomicInteger(0);
    private TextView progressDialogText;
    private ProgressBar progressDialogBar;
    private OnBackInvokedCallback backCallback;
    private AlertDialog exitDialog;
    private boolean installReceiverRegistered;

    static final class AppItem {
        String packageName = "";
        String label = "";
        String versionName = "";
        long versionCode;
        long sizeBytes;
        boolean system;
        boolean enabled = true;
        String sourceDir = "";
        String[] splitDirs;
        String nativeLibDir = "";
        boolean hasNative;
        long firstInstall;
        long lastUpdate;
        int targetSdk;
        int minSdk;
        String installer = "";
        String[] permissions;
        // Filled on the inventory thread so rows never do PackageManager
        // IPC or file stat calls on the main thread while rendering.
        Drawable icon;
        long[] splitSizes;
        boolean detailLoaded;
        boolean hiddenInProfile;
        boolean suspendedInProfile;
        final Set<String> dangerousPermissions = new HashSet<String>();
    }

    static final class EditorState {
        File sourceFile;
        String sourceKind = "installed"; // installed | file | bundle
        // Full split set (base first, then every split) when the source
        // is an installed split app or a picked .apks bundle. Null or
        // empty means a single-APK source in sourceFile. The whole set
        // is rewritten with one clone identity and installed together
        // in one multi-APK session; a lone split is never built.
        List<File> splitFiles;
        ApkInfo info;
        int attempt = 1;
        String label = "";
        String badge = "";
        String clonePackage = "";
        boolean harden;
        final Set<String> removed = new HashSet<String>();
        Registry.Entry prefill;
        // Custom clone icon: canonical centre-cropped square PNG bytes
        // plus its decoded preview. Null means keep the original icon.
        // customIconMissing is set on rebuild when the registry says a
        // custom icon was used but its private image file is gone
        // (for example after a registry import on another device).
        byte[] customIconPng;
        Bitmap customIconBitmap;
        boolean customIconMissing;
        // True when the full split set is available for cloning (an
        // installed base + splits, or a picked .apks bundle), so
        // Compatibility scores the complete-set path. This is a
        // different signal from ApkInfo.splitNames, which means the
        // single file itself declares it is a split (a lone split,
        // which cannot be cloned); feeding one into the other
        // double-counted the split warning.
        boolean splitInstalled;
        final Set<String> dangerousPermissions = new HashSet<String>();
        // Snapshot of the editor as opened, for unsaved-changes detection.
        String initialLabel = "";
        String initialBadge = "";
        String initialClonePackage = "";
        boolean initialHarden;
        String initialIconHash = "";
        final Set<String> initialRemoved = new HashSet<String>();

        boolean isDirty() {
            return !label.equals(initialLabel)
                    || !badge.equals(initialBadge)
                    || !clonePackage.equals(initialClonePackage)
                    || harden != initialHarden
                    || !iconHash().equals(initialIconHash)
                    || !removed.equals(initialRemoved);
        }

        /** Immutable-enough copy for a build: editor fields keep
         *  mutating on the UI thread while the build runs, and the
         *  build must sign/install/record exactly what was submitted,
         *  not whatever the fields contain when it reaches each stage. */
        EditorState copyForBuild() {
            EditorState c = new EditorState();
            c.sourceFile = sourceFile;
            c.sourceKind = sourceKind;
            c.splitFiles = splitFiles == null ? null
                    : new ArrayList<File>(splitFiles);
            c.info = info;
            c.attempt = attempt;
            c.label = label;
            c.badge = badge;
            c.clonePackage = clonePackage;
            c.harden = harden;
            c.removed.addAll(removed);
            c.prefill = prefill;
            c.customIconPng = customIconPng;
            c.customIconBitmap = customIconBitmap;
            c.customIconMissing = customIconMissing;
            c.splitInstalled = splitInstalled;
            c.dangerousPermissions.addAll(dangerousPermissions);
            return c;
        }

        /** Submitted-state fingerprint for install-result correlation. */
        String fingerprint() {
            java.util.List<String> sortedRemoved =
                    new ArrayList<String>(removed);
            Collections.sort(sortedRemoved);
            return label + "\n" + badge + "\n" + clonePackage + "\n"
                    + harden + "\n" + iconHash() + "\n" + sortedRemoved;
        }

        void snapshotInitial() {
            initialLabel = label;
            initialBadge = badge;
            initialClonePackage = clonePackage;
            initialHarden = harden;
            initialIconHash = iconHash();
            initialRemoved.clear();
            initialRemoved.addAll(removed);
        }

        String iconHash() {
            if (customIconPng == null) return "";
            try {
                byte[] digest = MessageDigest.getInstance("SHA-256")
                        .digest(customIconPng);
                StringBuilder sb = new StringBuilder();
                for (byte b : digest) sb.append(String.format(
                        Locale.US, "%02x", b & 0xFF));
                return sb.toString();
            } catch (Exception e) {
                return "icon-" + customIconPng.length;
            }
        }
    }

    private final BroadcastReceiver installReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (destroyed) return;
            int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS,
                    PackageInstaller.STATUS_FAILURE);
            String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
            String resultPackage = intent.getStringExtra(
                    PackageInstaller.EXTRA_PACKAGE_NAME);
            int resultSessionId = intent.getIntExtra(
                    PackageInstaller.EXTRA_SESSION_ID, -1);
            if (message == null || message.length() == 0) {
                message = InstallStatusReceiver.describe(status);
            }
            // Reload off the main thread: the receiver just rewrote the
            // registry, so this is a real file read, not a stamp hit.
            final int resultStatus = status;
            final String resultMessage = message;
            final String resultPkg = resultPackage;
            final int resultSession = resultSessionId;
            submit(new Runnable() {
                @Override public void run() {
                    registry.load();
                    runUi(new Runnable() {
                        @Override public void run() {
                            appsCache = null;
                            installedPackages = null;
                            appsByPackage = null;
                            boolean sessionKnownMatch = resultSession > 0
                                    && awaitingInstallSessionId > 0
                                    && resultSession
                                            == awaitingInstallSessionId;
                            boolean sessionMismatch = resultSession > 0
                                    && awaitingInstallSessionId > 0
                                    && resultSession
                                            != awaitingInstallSessionId;
                            // Package match alone is not identity: a
                            // stale session for the same package (an
                            // abandoned orphan resolving after a
                            // rebuild committed) must not clear the
                            // awaiting state or close the editor. An
                            // unknown-session result arriving while a
                            // build still runs is likewise not
                            // claimed; the committed build's own
                            // result resolves the editor.
                            boolean matchesAwaiting = resultPkg != null
                                    && resultPkg.equals(awaitingInstallPackage)
                                    && !sessionMismatch
                                    && (sessionKnownMatch || !buildRunning);
                            boolean appliesToEditor = matchesAwaiting
                                    && (!buildRunning || sessionKnownMatch)
                                    && editorOpen
                                    && editor != null
                                    && editor == awaitingInstallEditor
                                    && editor.fingerprint().equals(
                                            awaitingInstallFingerprint);
                            // Capture before clearing: the edited-editor
                            // case below still needs to know this result
                            // belonged to the editor that is open.
                            EditorState awaitingEditor = awaitingInstallEditor;
                            if (matchesAwaiting) {
                                // This install is resolved; a later
                                // commit records its own awaiting state.
                                awaitingInstallEditor = null;
                                awaitingInstallPackage = null;
                                awaitingInstallFingerprint = null;
                                awaitingInstallSessionId = 0;
                            }
                            if (!appliesToEditor) {
                                // The same editor is still open but was
                                // edited while the installer waited, so
                                // its fingerprint no longer matches the
                                // submitted state (F2). The result must
                                // not close the editor or discard those
                                // edits, but the build controls belong
                                // to this editor and no build is running:
                                // reset them, or Build stays disabled
                                // and Cancel stays visible yet dead
                                // (its build already committed). A
                                // different editor, or a newer build
                                // already running, keeps its own
                                // controls untouched.
                                boolean editedAwaitingEditor = matchesAwaiting
                                        && !buildRunning
                                        && editorOpen
                                        && editor != null
                                        && editor == awaitingEditor;
                                if (editedAwaitingEditor) {
                                    resetEditorBuildControls(editor);
                                    setEditorStatus(resultStatus
                                            == PackageInstaller.STATUS_SUCCESS
                                            ? "Clone installed successfully. "
                                                    + "Your later edits were "
                                                    + "kept and are not "
                                                    + "installed yet; build "
                                                    + "again to apply them."
                                            : resultMessage
                                                    + " Your edits were kept.",
                                            resultStatus
                                                    != PackageInstaller
                                                            .STATUS_SUCCESS);
                                }
                                // Result of an earlier committed install
                                // while a different build is running or
                                // a different editor is open (or none):
                                // report it, but never clear the current
                                // build's busy guard, delete the open
                                // editor's source, or jump sections.
                                toast(resultStatus
                                        == PackageInstaller.STATUS_SUCCESS
                                        ? "Clone installed successfully."
                                        : resultMessage);
                                loadAppsAsync(true);
                                return;
                            }
                            if (resultStatus == PackageInstaller.STATUS_SUCCESS) {
                                toast("Clone installed successfully.");
                                leaveEditorCleanup();
                                showSection("Clones");
                                loadAppsAsync(true);
                            } else {
                                setEditorStatus(resultMessage, true);
                                toast(resultMessage);
                                resetEditorBuildControls(editor);
                            }
                        }
                    });
                }
            });
        }
    };

    // ---------------------------------------------------------------- lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("cloneforge_ui", MODE_PRIVATE);
        registry = new Registry(this);
        registry.load();
        keyManager = new CloneKeyManager(this);
        executor = Executors.newFixedThreadPool(2);
        appFilter = prefs.getBoolean("show_system_default", false) ? 0 : 1;

        if (savedInstanceState != null) {
            section = savedInstanceState.getString("section", "Dashboard");
            searchQuery = savedInstanceState.getString("search", "");
            appFilter = savedInstanceState.getInt("filter", appFilter);
            appSort = savedInstanceState.getInt("sort", 0);
        }

        Window window = getWindow();
        window.setStatusBarColor(Ui.BLACK);
        window.setNavigationBarColor(Ui.BLACK);
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        // Edge-to-edge (F1): targetSdk 35 enforces it on Android 15/16,
        // so the content draws behind the status/navigation bars and
        // must pad itself by the window insets (see buildShell) or the
        // top bar sits under the status bar, the bottom of the screen
        // under the navigation bar, and the package field under the
        // keyboard. Opt in explicitly on every API level so the inset
        // padding is the single source of truth and is never doubled
        // by the system fitting the decor: setDecorFitsSystemWindows
        // exists from API 30; below that the layout system-ui flags
        // (API 16+) give the same behind-the-bars layout on minSdk 26.
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false);
        } else {
            window.getDecorView().setSystemUiVisibility(
                    View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                            | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        }

        buildShell();
        registerInstallReceiver();
        registerPredictiveBack();
        showSection(section);
        reconcilePendingInstallsAsync();
        cleanupStaleCacheAsync();
        loadAppsAsync(false);
    }

    @Override
    protected void onResume() {
        super.onResume();
        reducedMotionCache = null;
        // Stamp-checked inside Registry: no file read when unchanged.
        registry.load();
        if ("Clones".equals(section) && !editorOpen && !detailOpen) showSection("Clones");
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putString("section", section);
        outState.putString("search", searchQuery);
        outState.putInt("filter", appFilter);
        outState.putInt("sort", appSort);
    }

    @Override
    protected void onDestroy() {
        // Set first: every queued UI callback checks this and drops itself
        // instead of touching views/dialogs of a destroyed activity.
        destroyed = true;
        buildCancel.set(true);
        extractCancel.set(true);
        importCancel.set(true);
        importSeq.incrementAndGet();
        extractSeq.incrementAndGet();
        List<Future<?>> pending;
        synchronized (futures) {
            pending = new ArrayList<Future<?>>(futures);
            futures.clear();
        }
        for (Future<?> f : pending) f.cancel(true);
        if (executor != null) executor.shutdownNow();
        if (drawerPanel != null) drawerPanel.animate().cancel();
        if (scrim != null) scrim.animate().cancel();
        if (contentRoot != null) contentRoot.animate().cancel();
        if (installReceiverRegistered) {
            try { unregisterReceiver(installReceiver); } catch (Exception ignored) { }
            installReceiverRegistered = false;
        }
        if (backCallback != null && Build.VERSION.SDK_INT >= 33) {
            try {
                getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(backCallback);
            } catch (Exception ignored) { }
            backCallback = null;
        }
        if (exitDialog != null && exitDialog.isShowing()) exitDialog.dismiss();
        exitDialog = null;
        if (progressDialog != null && progressDialog.isShowing()) progressDialog.dismiss();
        progressDialog = null;
        progressDialogText = null;
        progressDialogBar = null;
        ui.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    private void registerInstallReceiver() {
        IntentFilter filter = new IntentFilter(InstallStatusReceiver.ACTION_RESULT);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(installReceiver, filter,
                    InstallStatusReceiver.PERMISSION, null,
                    Context.RECEIVER_NOT_EXPORTED);
        } else {
            // Before RECEIVER_NOT_EXPORTED, a dynamically registered
            // receiver was exported by default: any app could broadcast a
            // fake "install succeeded". The signature permission restricts
            // senders to this app's own signing key.
            registerReceiver(installReceiver, filter,
                    InstallStatusReceiver.PERMISSION, null);
        }
        installReceiverRegistered = true;
    }

    private void registerPredictiveBack() {
        if (Build.VERSION.SDK_INT < 33) return;
        backCallback = new OnBackInvokedCallback() {
            @Override
            public void onBackInvoked() {
                handleBack();
            }
        };
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT, backCallback);
    }

    @Override
    public void onBackPressed() {
        // Used below API 33; on API 33+ the predictive-back callback handles it.
        if (Build.VERSION.SDK_INT < 33) handleBack();
        else super.onBackPressed();
    }

    private void handleBack() {
        if (destroyed) return;
        if (drawerOpen) {
            setDrawer(false);
        } else if (editorOpen) {
            // Confirmation only when unsaved editor changes (or a running
            // build) would actually be lost; otherwise Back just leaves.
            requestLeaveEditor(new Runnable() {
                @Override public void run() { showSection("Apps"); }
            });
        } else if (detailOpen) {
            detailOpen = false;
            showSection("Apps");
        } else if (!"Dashboard".equals(section)) {
            showSection("Dashboard");
        } else {
            // Root/Dashboard: never exit silently. Internal Back above
            // stays immediate, and the editor dirty/build confirmation
            // takes precedence because it is checked first.
            confirmExit();
        }
    }

    /** Asks before exiting from the root screen: Stay / Exit. */
    private void confirmExit() {
        if (destroyed || isFinishing()) return;
        if (exitDialog != null && exitDialog.isShowing()) return;
        exitDialog = dialog("Exit CloneForge?",
                "Do you want to exit CloneForge?")
                .setPositiveButton("Exit", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        finish();
                    }
                })
                .setNegativeButton("Stay", null)
                .setOnDismissListener(new DialogInterface.OnDismissListener() {
                    @Override public void onDismiss(DialogInterface d) {
                        exitDialog = null;
                    }
                })
                .show();
    }

    /**
     * Runs {@code after} once the editor may be left. With no unsaved
     * changes this is immediate and silent; with unsaved changes (or a
     * build in progress) the user confirms discarding first.
     */
    private void requestLeaveEditor(final Runnable after) {
        final boolean thisEditorBuilding = buildRunning
                && buildingEditor == editor;
        if (!editorOpen || editor == null
                || (!editor.isDirty() && !thisEditorBuilding)) {
            leaveEditorCleanup();
            after.run();
            return;
        }
        String message = thisEditorBuilding
                ? "A clone build is in progress. Leaving now cancels the build "
                        + "and discards your unsaved editor changes."
                : "You have unsaved changes in the clone editor. "
                        + "Discard them and leave?";
        dialog("Discard unsaved changes?", message)
                .setPositiveButton("Discard", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        if (thisEditorBuilding) buildCancel.set(true);
                        leaveEditorCleanup();
                        after.run();
                    }
                })
                .setNegativeButton("Keep editing", null)
                .show();
    }

    /** Drops editor state and its imported-APK cache copy, if any. */
    private void leaveEditorCleanup() {
        editorOpen = false;
        iconPickSeq.incrementAndGet();
        if (editor != null && "file".equals(editor.sourceKind)
                && editor.sourceFile != null) {
            final File imported = editor.sourceFile;
            // The imported copy is only useful inside the editor; keeping
            // it would leave a full APK sitting in the cache indefinitely.
            submit(new Runnable() {
                @Override public void run() { imported.delete(); }
            });
        }
        if (editor != null && "bundle".equals(editor.sourceKind)
                && editor.sourceFile != null
                && editor.sourceFile.getParentFile() != null
                && editor.sourceFile.getParentFile().getName()
                        .startsWith("bundle-")) {
            // The extracted .apks set lives in its own cache directory;
            // remove the whole set, not just the base APK.
            final File bundleDir = editor.sourceFile.getParentFile();
            submit(new Runnable() {
                @Override public void run() { deleteRecursive(bundleDir); }
            });
        }
        editor = null;
        editorProgress = null;
        editorStatus = null;
        editorBuildButton = null;
        editorCancelButton = null;
    }

    private void refreshAll() {
        registry.load();
        appsCache = null;
        installedPackages = null;
        appsByPackage = null;
        sandboxStatusCache = null;
        sandboxProfileCountCache = -1;
        sandboxInOtherProfileCache = null;
        loadAppsAsync(true);
        if (!editorOpen && !detailOpen) showSection(section);
        toast("Refreshing…");
    }

    // ---------------------------------------------------------------- shell / drawer

    private boolean reducedMotion() {
        // Cached: this was a Settings-provider IPC on every drawer/screen
        // animation. Invalidated on resume and when the setting toggles.
        if (reducedMotionCache != null) return reducedMotionCache;
        boolean reduced = prefs.getBoolean("reduced_motion", false);
        if (!reduced) {
            try {
                float scale = Settings.Global.getFloat(getContentResolver(),
                        Settings.Global.ANIMATOR_DURATION_SCALE, 1f);
                reduced = scale == 0f;
            } catch (Exception e) {
                reduced = false;
            }
        }
        reducedMotionCache = reduced;
        return reduced;
    }

    private void buildShell() {
        root = new FrameLayout(this);
        // English-only UI: pin LTR so RTL system locales (for example
        // Persian) cannot mirror rows, the drawer, or label/value cards.
        root.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        root.setBackgroundColor(Ui.BLACK);

        mainPanel = new LinearLayout(this);
        mainPanel.setOrientation(LinearLayout.VERTICAL);
        mainPanel.setBackground(Ui.gloss(this, 0xFF121216, Ui.BLACK, 0, 0f));

        // Top bar
        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackground(Ui.gloss(this, 0xFF1E1B12, 0xFF100E08, Ui.STROKE, 0f));
        topBar.setPadding(Ui.dp(this, 8), Ui.dp(this, 10), Ui.dp(this, 8), Ui.dp(this, 10));

        TextView burger = Ui.text(this, "☰", 26f, Ui.GOLD_BRIGHT, true);
        burgerButton = burger;
        burger.setGravity(Gravity.CENTER);
        burger.setBackground(Ui.pressable(this, Ui.SURFACE, Ui.SURFACE2, Ui.STROKE, 12f));
        burger.setContentDescription("Open navigation menu");
        burger.setFocusable(true);
        burger.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { setDrawer(!drawerOpen); }
        });
        topBar.addView(burger, new LinearLayout.LayoutParams(Ui.dp(this, 52), Ui.dp(this, 52)));

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(Ui.dp(this, 12), 0, Ui.dp(this, 8), 0);
        topTitle = Ui.text(this, "CloneForge", 20f, Ui.TEXT, true);
        topSub = Ui.text(this, "", 13f, Ui.MUTED, false);
        topSub.setSingleLine(true);
        topSub.setEllipsize(TextUtils.TruncateAt.END);
        titles.addView(topTitle);
        titles.addView(topSub);
        topBar.addView(titles, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView refresh = Ui.text(this, "↻", 24f, Ui.GOLD_BRIGHT, true);
        refresh.setGravity(Gravity.CENTER);
        refresh.setBackground(Ui.pressable(this, Ui.SURFACE, Ui.SURFACE2, Ui.STROKE, 12f));
        refresh.setContentDescription("Refresh");
        refresh.setFocusable(true);
        refresh.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { refreshAll(); }
        });
        topBar.addView(refresh, new LinearLayout.LayoutParams(Ui.dp(this, 52), Ui.dp(this, 52)));
        mainPanel.addView(topBar, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Thin gold-red accent line under the top bar.
        LinearLayout accent = new LinearLayout(this);
        accent.setOrientation(LinearLayout.HORIZONTAL);
        View goldLine = new View(this);
        goldLine.setBackgroundColor(Ui.GOLD);
        View redLine = new View(this);
        redLine.setBackgroundColor(Ui.RED);
        accent.addView(goldLine, new LinearLayout.LayoutParams(0, Ui.dp(this, 3), 3f));
        accent.addView(redLine, new LinearLayout.LayoutParams(0, Ui.dp(this, 3), 1f));
        mainPanel.addView(accent);

        scrollView = new ScrollView(this);
        scrollView.setFillViewport(true);
        contentRoot = new LinearLayout(this);
        contentRoot.setOrientation(LinearLayout.VERTICAL);
        contentRoot.setPadding(Ui.dp(this, 16), Ui.dp(this, 10), Ui.dp(this, 16), Ui.dp(this, 28));
        scrollView.addView(contentRoot, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        mainPanel.addView(scrollView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        // A.R.J links bar, attached full-width at the very bottom in
        // layout flow (not a floating pill, not an overlay): it can
        // never cover content, and content, the drawer scrim, or the
        // keyboard can never cover it — it hides while the drawer or
        // keyboard is up instead.
        arjFooter = buildArjFooter();
        mainPanel.addView(arjFooter, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(mainPanel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // Scrim + drawer
        scrim = new View(this);
        scrim.setBackgroundColor(0xAA000000);
        scrim.setVisibility(View.GONE);
        scrim.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { setDrawer(false); }
        });
        root.addView(scrim, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        drawerPanel = buildDrawer();
        int drawerWidth = Math.min(Ui.dp(this, 340),
                (int) (getResources().getDisplayMetrics().widthPixels * 0.88f));
        FrameLayout.LayoutParams dlp = new FrameLayout.LayoutParams(
                drawerWidth, ViewGroup.LayoutParams.MATCH_PARENT);
        dlp.gravity = Gravity.START;
        drawerPanel.setLayoutParams(dlp);
        drawerPanel.setTranslationX(-drawerWidth);
        drawerPanel.setVisibility(View.INVISIBLE);
        root.addView(drawerPanel);

        // Edge-to-edge insets (F1): pad the main panel and the drawer
        // content by the system-bar / display-cutout / IME insets so
        // nothing interactive draws under the status bar, navigation
        // bar, cutout, or keyboard. The root and scrim stay full-bleed
        // (their black background fills behind the bars), and the
        // drawer background still reaches the screen edges; only its
        // content padding grows. Bottom padding on mainPanel shrinks
        // the scroll viewport above the keyboard, so the focused
        // field (for example the clone package name) can scroll into
        // view instead of hiding under the IME.
        root.setOnApplyWindowInsetsListener(
                new View.OnApplyWindowInsetsListener() {
                    @Override
                    public WindowInsets onApplyWindowInsets(View v,
                                                            WindowInsets insets) {
                        applyWindowInsets(insets);
                        return insets;
                    }
                });

        setContentView(root);
        root.requestApplyInsets();
    }

    /**
     * Applies system-bar, display-cutout and IME insets as padding.
     * API 30+ uses the typed insets (WindowInsets.Type / getInsets /
     * Insets are API 30/30/29, so they stay behind the SDK guard);
     * API 26-29 uses the legacy system-window insets plus the display
     * cutout safe insets (getDisplayCutout is API 28, guarded). No
     * API above 26 is touched unguarded.
     */
    private void applyWindowInsets(WindowInsets insets) {
        int left;
        int top;
        int right;
        int bottom;
        if (Build.VERSION.SDK_INT >= 30) {
            Insets bars = insets.getInsets(
                    WindowInsets.Type.systemBars()
                            | WindowInsets.Type.displayCutout());
            Insets ime = insets.getInsets(WindowInsets.Type.ime());
            left = bars.left;
            top = bars.top;
            right = bars.right;
            // The keyboard covers the navigation bar area: pad by
            // whichever reaches higher, never both added together.
            bottom = Math.max(bars.bottom, ime.bottom);
        } else {
            left = insets.getSystemWindowInsetLeft();
            top = insets.getSystemWindowInsetTop();
            right = insets.getSystemWindowInsetRight();
            bottom = insets.getSystemWindowInsetBottom();
            if (Build.VERSION.SDK_INT >= 28) {
                DisplayCutout cutout = insets.getDisplayCutout();
                if (cutout != null) {
                    left = Math.max(left, cutout.getSafeInsetLeft());
                    top = Math.max(top, cutout.getSafeInsetTop());
                    right = Math.max(right, cutout.getSafeInsetRight());
                    bottom = Math.max(bottom, cutout.getSafeInsetBottom());
                }
            }
        }
        if (mainPanel != null) {
            mainPanel.setPadding(left, top, right, bottom);
        }
        // Legacy insets cannot separate IME from the navigation bar;
        // a bottom inset beyond any nav bar means the keyboard is up.
        imeVisible = bottom > Ui.dp(this, 120);
        updateArjFooterVisibility();
        if (drawerPanel != null) {
            // Base drawer padding (18/22/18/18 dp, see buildDrawer)
            // plus the insets on every side.
            drawerPanel.setPadding(Ui.dp(this, 18) + left,
                    Ui.dp(this, 22) + top,
                    Ui.dp(this, 18) + right,
                    Ui.dp(this, 18) + bottom);
        }
    }

    private LinearLayout buildDrawer() {
        LinearLayout drawer = new LinearLayout(this);
        drawer.setOrientation(LinearLayout.VERTICAL);
        drawer.setBackground(Ui.gloss(this, 0xFF1B1912, 0xFF0D0D10, Ui.STROKE, 0f));
        drawer.setPadding(Ui.dp(this, 18), Ui.dp(this, 22), Ui.dp(this, 18), Ui.dp(this, 18));
        drawer.setElevation(Ui.dp(this, 12));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout brandTexts = new LinearLayout(this);
        brandTexts.setOrientation(LinearLayout.VERTICAL);
        brandTexts.addView(Ui.text(this, "CloneForge", 26f, Ui.GOLD_BRIGHT, true));
        brandTexts.addView(Ui.text(this, "Clone · Sandbox · Extract", 13f, Ui.MUTED, false));
        brandTexts.addView(Ui.text(this, "by A.R.J", 13f, Ui.RED_BRIGHT, true));
        header.addView(brandTexts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView close = Ui.text(this, "✕", 20f, Ui.MUTED, true);
        close.setGravity(Gravity.CENTER);
        close.setBackground(Ui.pressable(this, Ui.SURFACE, Ui.SURFACE2, Ui.STROKE, 12f));
        close.setContentDescription("Close navigation menu");
        close.setFocusable(true);
        close.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { setDrawer(false); }
        });
        header.addView(close, new LinearLayout.LayoutParams(Ui.dp(this, 48), Ui.dp(this, 48)));
        drawer.addView(header);
        drawer.addView(Ui.divider(this));

        ScrollView navScroll = new ScrollView(this);
        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.VERTICAL);
        navRows.clear();
        for (int i = 0; i < SECTIONS.length; i++) {
            final String name = SECTIONS[i];
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(Ui.dp(this, 12), Ui.dp(this, 10), Ui.dp(this, 12), Ui.dp(this, 10));
            row.setMinimumHeight(Ui.dp(this, 56));
            View bar = new View(this);
            bar.setTag("bar");
            row.addView(bar, new LinearLayout.LayoutParams(Ui.dp(this, 4), Ui.dp(this, 36)));
            TextView glyph = Ui.text(this, SECTION_GLYPHS[i], 18f, Ui.GOLD_BRIGHT, true);
            glyph.setTag("glyph");
            glyph.setGravity(Gravity.CENTER);
            row.addView(glyph, new LinearLayout.LayoutParams(Ui.dp(this, 36),
                    ViewGroup.LayoutParams.WRAP_CONTENT));
            LinearLayout texts = new LinearLayout(this);
            texts.setOrientation(LinearLayout.VERTICAL);
            texts.setPadding(Ui.dp(this, 8), 0, 0, 0);
            TextView label = Ui.text(this, name, 17f, Ui.TEXT, true);
            label.setTag("label");
            label.setSingleLine(true);
            label.setEllipsize(TextUtils.TruncateAt.END);
            texts.addView(label);
            TextView sub = Ui.text(this, SECTION_SUBS[i], 12f, Ui.FAINT, false);
            sub.setSingleLine(true);
            sub.setEllipsize(TextUtils.TruncateAt.END);
            texts.addView(sub);
            row.addView(texts, new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            row.setTag(name);
            row.setFocusable(true);
            row.setContentDescription(name + ". " + SECTION_SUBS[i]);
            row.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    setDrawer(false);
                    navigateFromDrawer(name);
                }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.setMargins(0, Ui.dp(this, 3), 0, Ui.dp(this, 3));
            row.setLayoutParams(lp);
            nav.addView(row);
            navRows.add(row);
        }
        nav.addView(Ui.divider(this));
        nav.addView(Ui.text(this, "QUICK ACTIONS", 12f, Ui.FAINT, true));
        nav.addView(drawerAction("⇪", "Clone from APK / .apks file",
                "Pick an .apk and build a clone", new Runnable() {
                    @Override public void run() { pickApkFile(); }
                }));
        nav.addView(drawerAction("⧉", "Registry export / import",
                "Back up or restore clone records", new Runnable() {
                    @Override public void run() { showSection("Clones"); }
                }));
        nav.addView(drawerAction("⬣", "Sandbox setup & controls",
                "Isolated managed profile", new Runnable() {
                    @Override public void run() { showSection("Sandbox"); }
                }));
        nav.addView(drawerAction("↻", "Refresh installed apps",
                "Reload packages, clones and storage", new Runnable() {
                    @Override public void run() { refreshAll(); }
                }));
        navScroll.addView(nav);
        drawer.addView(navScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        drawer.addView(Ui.divider(this));
        LinearLayout drawerLinks = buildArjLinks();
        LinearLayout.LayoutParams linksLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        linksLp.setMargins(0, Ui.dp(this, 14), 0, Ui.dp(this, 10));
        drawer.addView(drawerLinks, linksLp);
        TextView drawerCopy = Ui.text(this, "\u00A9 A.R.J", 11f,
                0xFFAA9C78, false);
        drawerCopy.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams drawerCopyLp =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        drawerCopyLp.setMargins(0, 0, 0, Ui.dp(this, 6));
        drawer.addView(drawerCopy, drawerCopyLp);
        drawer.addView(Ui.text(this, "Version 1.0.2 · Fully local · No network",
                12f, Ui.FAINT, false));
        return drawer;
    }


    // ---------------------------------------------------------------- A.R.J links

    /**
     * Attached bottom bar (never a floating pill): full-width panel
     * background with a top border, three circular A.R.J links
     * centered above a small copy line. No corner radius, no
     * elevation/shadow, no side or bottom margin gap — the bar sits
     * flush in the reserved bottom strip below the content scroller
     * (mainPanel insets carry the system-bar safe area).
     */
    private LinearLayout buildArjFooter() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.VERTICAL);
        bar.setGravity(Gravity.CENTER_HORIZONTAL);
        bar.setBackgroundColor(Ui.SURFACE);
        View topBorder = new View(this);
        topBorder.setBackgroundColor(0x59E8B73A);
        bar.addView(topBorder, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Ui.dp(this, 1)));
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        inner.setGravity(Gravity.CENTER_HORIZONTAL);
        inner.setPadding(Ui.dp(this, 12), Ui.dp(this, 8),
                Ui.dp(this, 12), Ui.dp(this, 6));
        inner.addView(buildArjLinks());
        TextView copy = Ui.text(this, "\u00A9 A.R.J", 11f, 0xFFAA9C78, false);
        copy.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams copyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        copyLp.setMargins(0, Ui.dp(this, 5), 0, 0);
        inner.addView(copy, copyLp);
        bar.addView(inner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        return bar;
    }

    /** GitHub, A.R.J apps home, and donate: 46dp circular links. */
    private LinearLayout buildArjLinks() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER);
        row.addView(arjLinkButton("A.R.J on GitHub",
                "https://github.com/ARJ-CODEX", null));
        row.addView(arjLinkButton("A.R.J apps",
                "https://arj-apps.pages.dev", "arj-home.webp"));
        row.addView(arjLinkButton("Support A.R.J",
                "https://arj-donate.pages.dev", "arj-donate.webp"));
        return row;
    }

    private FrameLayout arjLinkButton(String description, final String url,
                                      String assetName) {
        final FrameLayout button = new FrameLayout(this);
        GradientDrawable circle = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF23232F, 0xFF101016});
        circle.setShape(GradientDrawable.OVAL);
        circle.setStroke(Ui.dp(this, 1), 0x8CE8B73A);
        button.setBackground(circle);
        button.setClipToOutline(true);
        button.setOutlineProvider(new ViewOutlineProvider() {
            @Override public void getOutline(View view, Outline outline) {
                outline.setOval(0, 0, view.getWidth(), view.getHeight());
            }
        });
        button.setFocusable(true);
        button.setContentDescription(description);
        if (assetName == null) {
            ImageView mark = new ImageView(this);
            int id = getResources().getIdentifier(
                    "arj_github", "drawable", getPackageName());
            if (id != 0) mark.setImageResource(id);
            FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                    Ui.dp(this, 25), Ui.dp(this, 25), Gravity.CENTER);
            button.addView(mark, lp);
        } else {
            ImageView image = new ImageView(this);
            image.setScaleType(ImageView.ScaleType.CENTER_CROP);
            InputStream in = null;
            try {
                in = getAssets().open(assetName);
                Bitmap bitmap = BitmapFactory.decodeStream(in);
                if (bitmap != null) image.setImageBitmap(bitmap);
            } catch (IOException e) {
                // Link stays tappable even if its artwork cannot load.
            } finally {
                if (in != null) {
                    try { in.close(); } catch (IOException ignored) { }
                }
            }
            button.addView(image, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));
        }
        button.setOnTouchListener(new View.OnTouchListener() {
            @Override public boolean onTouch(View v, MotionEvent event) {
                if (!reducedMotion()) {
                    if (event.getAction() == MotionEvent.ACTION_DOWN) {
                        v.animate().scaleX(0.93f).scaleY(0.93f)
                                .setDuration(90).start();
                    } else if (event.getAction() == MotionEvent.ACTION_UP
                            || event.getAction() == MotionEvent.ACTION_CANCEL) {
                        v.animate().scaleX(1f).scaleY(1f)
                                .setDuration(120).start();
                    }
                }
                return false;
            }
        });
        button.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openArjLink(url); }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                Ui.dp(this, 46), Ui.dp(this, 46));
        lp.setMargins(Ui.dp(this, 7), 0, Ui.dp(this, 7), 0);
        button.setLayoutParams(lp);
        return button;
    }

    private void openArjLink(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException e) {
            toast("No browser found to open this link.");
        }
    }

    /**
     * The footer never sits under the drawer scrim or the keyboard:
     * INVISIBLE (space kept, no reflow) while the drawer is open,
     * GONE (room for the keyboard) while the IME is up.
     */
    private void updateArjFooterVisibility() {
        if (arjFooter == null) return;
        if (imeVisible) {
            arjFooter.setVisibility(View.GONE);
        } else if (drawerOpen) {
            arjFooter.setVisibility(View.INVISIBLE);
        } else {
            arjFooter.setVisibility(View.VISIBLE);
        }
    }

    /** One tappable drawer quick-action row (56dp target, no overflow). */
    private LinearLayout drawerAction(String glyphText, String labelText,
                                      String subText, final Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(Ui.dp(this, 12), Ui.dp(this, 10), Ui.dp(this, 12), Ui.dp(this, 10));
        row.setMinimumHeight(Ui.dp(this, 56));
        row.setBackground(Ui.pressable(this, Ui.SURFACE, Ui.SURFACE2, Ui.STROKE, 12f));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, Ui.dp(this, 3), 0, Ui.dp(this, 3));
        row.setLayoutParams(lp);
        TextView glyph = Ui.text(this, glyphText, 18f, Ui.RED_BRIGHT, true);
        glyph.setGravity(Gravity.CENTER);
        row.addView(glyph, new LinearLayout.LayoutParams(Ui.dp(this, 36),
                ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(Ui.dp(this, 8), 0, 0, 0);
        TextView label = Ui.text(this, labelText, 16f, Ui.TEXT, true);
        label.setSingleLine(true);
        label.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(label);
        TextView sub = Ui.text(this, subText, 12f, Ui.FAINT, false);
        sub.setSingleLine(true);
        sub.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(sub);
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.setFocusable(true);
        row.setContentDescription(labelText + ". " + subText);
        row.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                setDrawer(false);
                if (editorOpen) {
                    requestLeaveEditor(action);
                } else {
                    action.run();
                }
            }
        });
        return row;
    }

    /** Drawer navigation, guarded by the same unsaved-changes rule as Back. */
    private void navigateFromDrawer(final String name) {
        if (editorOpen) {
            requestLeaveEditor(new Runnable() {
                @Override public void run() {
                    detailOpen = false;
                    showSection(name);
                }
            });
        } else {
            detailOpen = false;
            showSection(name);
        }
    }

    private void refreshNavSelection() {
        for (View row : navRows) {
            boolean selected = section.equals(row.getTag());
            row.setBackground(selected
                    ? Ui.pressable(this, 0xFF2A2110, 0xFF3A2D14, Ui.GOLD_DARK, 12f)
                    : Ui.pressable(this, 0xFF141418, Ui.SURFACE2, 0, 12f));
            View bar = row.findViewWithTag("bar");
            if (bar != null) bar.setBackgroundColor(selected ? Ui.GOLD : 0x00000000);
            TextView label = (TextView) row.findViewWithTag("label");
            if (label != null) label.setTextColor(selected ? Ui.GOLD_BRIGHT : Ui.TEXT);
            TextView glyph = (TextView) row.findViewWithTag("glyph");
            if (glyph != null) glyph.setTextColor(selected ? Ui.RED_BRIGHT : Ui.GOLD_BRIGHT);
            row.setSelected(selected);
        }
    }

    private void setDrawer(boolean open) {
        if (destroyed || drawerPanel == null) return;
        drawerOpen = open;
        updateArjFooterVisibility();
        if (burgerButton != null) {
            burgerButton.setContentDescription(
                    open ? "Close navigation menu" : "Open navigation menu");
        }
        // Cancel any in-flight slide/fade so rapid toggles cannot leave
        // the drawer or scrim in a half-shown state.
        drawerPanel.animate().cancel();
        scrim.animate().cancel();
        int width = drawerPanel.getWidth();
        if (width == 0) width = Ui.dp(this, 340);
        if (reducedMotion()) {
            drawerPanel.setVisibility(open ? View.VISIBLE : View.INVISIBLE);
            drawerPanel.setTranslationX(open ? 0f : -width);
            scrim.setVisibility(open ? View.VISIBLE : View.GONE);
            scrim.setAlpha(open ? 1f : 0f);
            return;
        }
        if (open) {
            drawerPanel.setVisibility(View.VISIBLE);
            scrim.setVisibility(View.VISIBLE);
            scrim.setAlpha(0f);
            scrim.animate().alpha(1f).setDuration(220).start();
            drawerPanel.animate().translationX(0f).setDuration(240)
                    .setInterpolator(new DecelerateInterpolator()).start();
        } else {
            scrim.animate().alpha(0f).setDuration(200)
                    .withEndAction(new Runnable() {
                        @Override public void run() {
                            if (!destroyed && !drawerOpen) scrim.setVisibility(View.GONE);
                        }
                    }).start();
            drawerPanel.animate().translationX(-width).setDuration(220)
                    .setInterpolator(new DecelerateInterpolator())
                    .withEndAction(new Runnable() {
                        @Override public void run() {
                            if (!destroyed && !drawerOpen) {
                                drawerPanel.setVisibility(View.INVISIBLE);
                            }
                        }
                    }).start();
        }
    }

    private void showSection(String name) {
        if (destroyed) return;
        section = name;
        detailOpen = false;
        // The editor lives under Apps; navigating anywhere else closes it.
        // (This was `editorOpen && false` — always false, written as if
        // conditional. Callers that must confirm discarding unsaved
        // changes go through requestLeaveEditor before reaching here.)
        if (!"Apps".equals(name)) editorOpen = false;
        topTitle.setText("CloneForge");
        int idx = 0;
        for (int i = 0; i < SECTIONS.length; i++) if (SECTIONS[i].equals(name)) idx = i;
        topSub.setText(name + " — " + SECTION_SUBS[idx]);
        refreshNavSelection();
        contentRoot.removeAllViews();
        scrollView.scrollTo(0, 0);
        if ("Dashboard".equals(name)) buildDashboard();
        else if ("Apps".equals(name)) buildApps();
        else if ("Clones".equals(name)) buildClones();
        else if ("Sandbox".equals(name)) buildSandbox();
        else if ("Extract".equals(name)) buildExtract();
        else if ("Guide".equals(name)) buildGuide();
        else if ("Support".equals(name)) buildSupport();
        else if ("Settings".equals(name)) buildSettings();
        animateContentIn();
    }

    private void animateContentIn() {
        if (destroyed || contentRoot == null) return;
        contentRoot.animate().cancel();
        if (reducedMotion()) {
            contentRoot.setAlpha(1f);
            contentRoot.setTranslationY(0f);
            return;
        }
        contentRoot.setAlpha(0f);
        contentRoot.setTranslationY(Ui.dp(this, 14));
        contentRoot.animate().alpha(1f).translationY(0f).setDuration(200)
                .setInterpolator(new DecelerateInterpolator()).start();
    }

    private void setContentTitle(String title, String sub) {
        topSub.setText(sub);
        contentRoot.removeAllViews();
        scrollView.scrollTo(0, 0);
        contentRoot.addView(Ui.title(this, title));
    }

    // ---------------------------------------------------------------- small helpers

    private void toast(String message) {
        if (destroyed) return;
        Toast toast = Toast.makeText(this, message, Toast.LENGTH_LONG);
        // Lifted clear of the A.R.J links bar at the very bottom.
        toast.setGravity(Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL,
                0, Ui.dp(this, 118));
        toast.show();
    }

    /**
     * Runs on the UI thread unless the activity is destroyed. Background
     * completions routinely race with finish/rotation teardown; without
     * this guard they touched dead views and showed dialogs on a finished
     * activity (BadTokenException).
     */
    private void runUi(final Runnable r) {
        if (destroyed) return;
        if (Looper.myLooper() == Looper.getMainLooper()) {
            r.run();
        } else {
            ui.post(new Runnable() {
                @Override public void run() {
                    if (!destroyed) r.run();
                }
            });
        }
    }

    /**
     * Submits background work and tracks its future for cancellation in
     * onDestroy. Completed futures remove themselves (and each submit
     * prunes any that finished), so the list stays bounded by in-flight
     * work instead of growing for the whole session.
     */
    private boolean submit(final Runnable r) {
        if (destroyed || executor == null || executor.isShutdown()) return false;
        final Future<?>[] holder = new Future<?>[1];
        Runnable wrapped = new Runnable() {
            @Override public void run() {
                try {
                    r.run();
                } finally {
                    synchronized (futures) {
                        if (holder[0] != null) futures.remove(holder[0]);
                    }
                }
            }
        };
        Future<?> future;
        try {
            future = executor.submit(wrapped);
        } catch (RuntimeException rejected) {
            return false;
        }
        holder[0] = future;
        synchronized (futures) {
            // Prune anything already done (including this task if it raced
            // to completion before holder[0] was assigned).
            for (int i = futures.size() - 1; i >= 0; i--) {
                if (futures.get(i).isDone()) futures.remove(i);
            }
            if (!future.isDone()) futures.add(future);
        }
        return true;
    }

    /**
     * Dialog builder that keeps dialogs inside the system bars and
     * above the keyboard (F1): unlike the activity, a floating dialog
     * opts back into decor fitting on API 30+ (setDecorFitsSystemWindows
     * is API 30, guarded), and adjustResize keeps its input field and
     * buttons reachable when the IME opens. Builder.show() routes
     * through create(), so every dialog() call site gets this.
     */
    private final class DialogBuilder extends AlertDialog.Builder {
        DialogBuilder() {
            super(MainActivity.this,
                    android.R.style.Theme_Material_Dialog_Alert);
        }

        @Override
        public AlertDialog create() {
            AlertDialog dialog = super.create();
            Window window = dialog.getWindow();
            if (window != null) {
                if (Build.VERSION.SDK_INT >= 30) {
                    window.setDecorFitsSystemWindows(true);
                }
                window.setSoftInputMode(
                        WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
            }
            return dialog;
        }
    }

    private AlertDialog.Builder dialog(String title, String message) {
        AlertDialog.Builder b = new DialogBuilder();
        b.setTitle(title);
        if (message != null) b.setMessage(message);
        return b;
    }

    private void confirm(String title, String message, String positive,
                         final Runnable action) {
        if (destroyed || isFinishing()) return;
        dialog(title, message)
                .setPositiveButton(positive, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) { action.run(); }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void infoDialog(String title, String message) {
        if (destroyed || isFinishing()) return;
        dialog(title, message).setPositiveButton("OK", null).show();
    }

    /** Shows a progress dialog; returns its generation token. */
    private int showProgressDialog(String title, final AtomicBoolean cancelFlag) {
        if (destroyed || isFinishing()) return -1;
        dismissProgressDialogNow();
        final int gen = ++progressDialogGen;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(Ui.dp(this, 22), Ui.dp(this, 16), Ui.dp(this, 22), Ui.dp(this, 8));
        progressDialogText = Ui.body(this, "Working…");
        progressDialogBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressDialogBar.setMax(100);
        progressDialogBar.setIndeterminate(true);
        box.addView(progressDialogText);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, Ui.dp(this, 14), 0, Ui.dp(this, 6));
        box.addView(progressDialogBar, lp);
        progressDialog = dialog(title, null)
                .setView(box)
                .setCancelable(false)
                .setNegativeButton("Cancel", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        cancelFlag.set(true);
                    }
                })
                .create();
        progressDialog.show();
        return gen;
    }

    private void updateProgressDialog(final int gen, final int percent,
                                      final String message) {
        runUi(new Runnable() {
            @Override public void run() {
                if (gen != progressDialogGen) return;
                if (progressDialogText != null && message != null) {
                    progressDialogText.setText(message);
                }
                if (progressDialogBar != null && percent >= 0) {
                    progressDialogBar.setIndeterminate(false);
                    progressDialogBar.setProgress(Math.min(100, percent));
                }
            }
        });
    }

    /** Dismisses only the dialog of generation {@code gen}: a stale
     *  job finishing late must not dismiss its replacement's dialog. */
    private void dismissProgressDialog(final int gen) {
        runUi(new Runnable() {
            @Override public void run() {
                if (gen != progressDialogGen) return;
                dismissProgressDialogNow();
            }
        });
    }

    private void dismissProgressDialogNow() {
        if (progressDialog != null && progressDialog.isShowing()) {
            progressDialog.dismiss();
        }
        progressDialog = null;
        progressDialogText = null;
        progressDialogBar = null;
    }

    private static long dirSize(File dir) {
        if (dir == null || !dir.exists()) return 0L;
        if (dir.isFile()) return dir.length();
        long total = 0;
        File[] files = dir.listFiles();
        if (files != null) for (File f : files) total += dirSize(f);
        return total;
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] files = f.listFiles();
            if (files != null) for (File child : files) deleteRecursive(child);
        }
        f.delete();
    }

    /**
     * Deletes stale build/import artifacts from a previous session (a
     * killed process can leave a full unsigned + signed APK and an
     * imported APK in the cache). Only files older than this activity are
     * touched, so a build started immediately cannot be cleaned up from
     * under itself.
     */
    private void cleanupStaleCacheAsync() {
        final long cutoff = System.currentTimeMillis();
        final File cache = getCacheDir();
        submit(new Runnable() {
            @Override public void run() {
                File[] files = cache.listFiles();
                if (files == null) return;
                for (File f : files) {
                    String name = f.getName();
                    boolean stale = name.startsWith("clone-unsigned")
                            || name.startsWith("clone-signed")
                            || name.equals("imported.apk")
                            || (name.startsWith("imported-")
                                    && name.endsWith(".apk.tmp"))
                            || name.startsWith("extract-staging");
                    if (stale && f.isFile() && f.lastModified() < cutoff) f.delete();
                    // Split-set build output and extracted .apks bundles
                    // live in per-job directories; a killed process can
                    // leave a whole set behind the same way.
                    boolean staleDir = name.startsWith("clone-set-")
                            || name.startsWith("bundle-");
                    if (staleDir && f.isDirectory()
                            && f.lastModified() < cutoff) {
                        deleteRecursive(f);
                    }
                }
            }
        });
    }

    /**
     * Restores the open editor's build controls to their idle state:
     * Build enabled only for a buildable editor (not a lone split, a
     * currently valid package name, no build running), Cancel and
     * progress hidden. Used after an install result resolves — including
     * when the editor was edited while waiting (F2) — so the controls
     * never stay disabled/dead for an editor that is still open.
     */
    private void resetEditorBuildControls(EditorState st) {
        if (editorBuildButton != null) {
            editorBuildButton.setEnabled(!buildRunning
                    && editorPackageValid && !isLoneSplit(st));
        }
        if (editorCancelButton != null) {
            editorCancelButton.setVisibility(View.GONE);
        }
        if (editorProgress != null) {
            editorProgress.setVisibility(View.GONE);
        }
    }

    /** Registers a cache-using job (build/import/extract) atomically;
     *  false while a cache clear is registered, so the job must wait
     *  instead of racing the deletion (F3). Pair with endCacheUse(). */
    private boolean beginCacheUse() {
        synchronized (cacheLock) {
            if (cacheClearing) return false;
            cacheUsers++;
            return true;
        }
    }

    private void endCacheUse() {
        synchronized (cacheLock) {
            if (cacheUsers > 0) cacheUsers--;
        }
    }

    /** Registers a cache clear exclusively and atomically; false while
     *  any cache-using job is registered or a clear is already
     *  registered. Checking buildRunning/extractRunning at tap time was
     *  not enough: the clear runs later on the executor, and a build or
     *  import started in between lost its cache files (F3). */
    private boolean beginCacheClear() {
        synchronized (cacheLock) {
            if (cacheClearing || cacheUsers > 0) return false;
            cacheClearing = true;
            return true;
        }
    }

    private void endCacheClear() {
        synchronized (cacheLock) {
            cacheClearing = false;
        }
    }

    /**
     * Clears cache contents without deleting the cache directory itself
     * (Android and in-flight code expect it to exist) and without
     * removing the APK the open editor is currently working from.
     */
    private void clearCacheContents() {
        File cache = getCacheDir();
        // Keep everything the open editor is working from: the single
        // source file, or every file of a split set (which may live in
        // an extracted-bundle directory that must not be recursed into).
        Set<String> keep = new HashSet<String>();
        if (editor != null) {
            if (editor.sourceFile != null) {
                keep.add(editor.sourceFile.getAbsolutePath());
            }
            if (editor.splitFiles != null) {
                for (File split : editor.splitFiles) {
                    if (split != null) keep.add(split.getAbsolutePath());
                }
            }
        }
        File[] files = cache.listFiles();
        if (files != null) {
            for (File f : files) {
                String path = f.getAbsolutePath();
                boolean kept = keep.contains(path);
                if (!kept && f.isDirectory()) {
                    for (String keptPath : keep) {
                        if (keptPath.startsWith(path + File.separator)) {
                            kept = true;
                            break;
                        }
                    }
                }
                if (kept) continue;
                deleteRecursive(f);
            }
        }
        if (!cache.exists()) cache.mkdirs();
    }

    /**
     * Fills a Ui.kv value asynchronously: recursive cache sizing, registry
     * size and key-storage size are file I/O and must not run while the
     * dashboard/settings screen is being built on the main thread.
     */
    private void fillStorageAsync(final LinearLayout registryRow,
                                  final LinearLayout keysRow,
                                  final LinearLayout cacheRow) {
        submit(new Runnable() {
            @Override public void run() {
                final long registryBytes = registry.file().exists()
                        ? registry.file().length() : 0L;
                final long keyBytes = keyManager.storageBytes();
                final long cacheBytes = dirSize(getCacheDir());
                runUi(new Runnable() {
                    @Override public void run() {
                        setKvValue(registryRow, Ui.bytes(registryBytes));
                        setKvValue(keysRow, Ui.bytes(keyBytes));
                        setKvValue(cacheRow, Ui.bytes(cacheBytes));
                    }
                });
            }
        });
    }

    private static void setKvValue(LinearLayout row, String value) {
        if (row == null || row.getChildCount() < 2) return;
        View v = row.getChildAt(1);
        if (v instanceof TextView) ((TextView) v).setText(value);
    }

    private boolean isInstalled(String pkg) {
        // The inventory already knows every installed package; consulting
        // it avoids a PackageManager IPC per clone row and per keystroke
        // in the editor's package-name validator. Falls back to the
        // PackageManager only before the first inventory load finishes.
        Set<String> known = installedPackages;
        if (known != null) return known.contains(pkg);
        try {
            getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private void launchPackage(final String pkg) {
        submit(new Runnable() {
            @Override public void run() {
                final Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
                runUi(new Runnable() {
                    @Override public void run() {
                        if (launch == null) {
                            toast("This package has no launchable screen.");
                            return;
                        }
                        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        try {
                            startActivity(launch);
                        } catch (Exception e) {
                            toast("Could not launch: " + e.getMessage());
                        }
                    }
                });
            }
        });
    }

    private void openAppSettings(String pkg) {
        Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:" + pkg));
        try {
            startActivity(intent);
        } catch (Exception e) {
            toast("Could not open app settings: " + e.getMessage());
        }
    }

    private void requestUninstall(final String pkg) {
        Intent intent = new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg));
        try {
            startActivityForResult(intent, REQ_UNINSTALL);
        } catch (Exception e) {
            toast("Could not open the uninstaller: " + e.getMessage());
        }
    }

    private boolean isDangerousPermission(String permission) {
        try {
            PermissionInfo info = getPackageManager().getPermissionInfo(permission, 0);
            return (info.protectionLevel & PermissionInfo.PROTECTION_MASK_BASE)
                    == PermissionInfo.PROTECTION_DANGEROUS;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Resolves which of these permissions are dangerous. One
     * PackageManager IPC per permission, so callers run this on a
     * background thread and render from the returned set.
     */
    private Set<String> computeDangerousPermissions(List<String> permissions) {
        Set<String> dangerous = new HashSet<String>();
        if (permissions != null) {
            for (String permission : permissions) {
                if (isDangerousPermission(permission)) dangerous.add(permission);
            }
        }
        return dangerous;
    }

    // ---------------------------------------------------------------- app inventory

    private void loadAppsAsync(final boolean force) {
        if (appsLoading) {
            if (force) appsReloadPending = true;
            return;
        }
        if (appsCache != null && !force) return;
        appsLoading = true;
        boolean submitted = submit(new Runnable() {
            @Override public void run() {
                final List<AppItem> loaded = new ArrayList<AppItem>();
                try {
                    PackageManager pm = getPackageManager();
                    List<PackageInfo> packages = pm.getInstalledPackages(0);
                    for (PackageInfo pi : packages) {
                        ApplicationInfo ai = pi.applicationInfo;
                        if (ai == null) continue;
                        AppItem item = new AppItem();
                        item.packageName = pi.packageName;
                        CharSequence label = ai.loadLabel(pm);
                        item.label = label == null ? pi.packageName : label.toString();
                        item.versionName = pi.versionName == null ? "" : pi.versionName;
                        item.versionCode = Build.VERSION.SDK_INT >= 28
                                ? pi.getLongVersionCode() : pi.versionCode;
                        item.system = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                                || (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
                        item.enabled = ai.enabled;
                        item.sourceDir = ai.sourceDir == null ? "" : ai.sourceDir;
                        item.splitDirs = ai.splitSourceDirs;
                        item.nativeLibDir = ai.nativeLibraryDir == null ? "" : ai.nativeLibraryDir;
                        item.hasNative = hasNativeLibs(item.nativeLibDir);
                        item.firstInstall = pi.firstInstallTime;
                        item.lastUpdate = pi.lastUpdateTime;
                        item.targetSdk = ai.targetSdkVersion;
                        item.minSdk = ai.minSdkVersion;
                        item.sizeBytes = apkSize(item);
                        if (item.splitDirs != null) {
                            item.splitSizes = new long[item.splitDirs.length];
                            for (int i = 0; i < item.splitDirs.length; i++) {
                                item.splitSizes[i] = new File(item.splitDirs[i]).length();
                            }
                        }
                        try {
                            item.icon = pm.getApplicationIcon(item.packageName);
                        } catch (Exception ignored) {
                            item.icon = null;
                        }
                        loaded.add(item);
                    }
                } catch (Exception ignored) {
                    // Partial inventory is still shown; refresh can retry.
                }
                // Profile state for the sandbox rows, resolved here rather
                // than with two DevicePolicyManager IPCs per rendered row.
                try {
                    DevicePolicyManager dpm = dpm();
                    if (dpm != null && dpm.isProfileOwnerApp(getPackageName())) {
                        ComponentName admin = AdminReceiver.component(MainActivity.this);
                        for (AppItem item : loaded) {
                            try {
                                item.hiddenInProfile =
                                        dpm.isApplicationHidden(admin, item.packageName);
                            } catch (Exception ignored) { }
                            try {
                                item.suspendedInProfile =
                                        dpm.isPackageSuspended(admin, item.packageName);
                            } catch (Exception ignored) { }
                        }
                    }
                } catch (Exception ignored) { }
                boolean ownerCache = false;
                boolean managedCache = false;
                boolean provisioningCache = false;
                int profileCountCache = 1;
                Boolean inOtherProfileCache = null;
                try {
                    DevicePolicyManager dpm = dpm();
                    UserManager um = (UserManager) getSystemService(USER_SERVICE);
                    ownerCache = dpm != null && dpm.isProfileOwnerApp(getPackageName());
                    managedCache = um != null && Build.VERSION.SDK_INT >= 30
                            && um.isManagedProfile();
                    profileCountCache = um == null ? 1 : um.getUserProfiles().size();
                    provisioningCache = dpm != null && dpm.isProvisioningAllowed(
                            DevicePolicyManager.ACTION_PROVISION_MANAGED_PROFILE);
                    if (!ownerCache && !managedCache && profileCountCache > 1) {
                        // Another profile existing proves nothing about
                        // CloneForge: verify whether a badged copy is
                        // actually installed inside it before the UI
                        // offers to open one. Failure stays unknown.
                        try {
                            LauncherApps launcherApps = (LauncherApps)
                                    getSystemService(LAUNCHER_APPS_SERVICE);
                            UserHandle mine = android.os.Process.myUserHandle();
                            boolean found = false;
                            for (UserHandle profile : launcherApps.getProfiles()) {
                                if (profile.equals(mine)) continue;
                                List<LauncherActivityInfo> activities =
                                        launcherApps.getActivityList(
                                                getPackageName(), profile);
                                if (activities != null && !activities.isEmpty()) {
                                    found = true;
                                    break;
                                }
                            }
                            inOtherProfileCache = Boolean.valueOf(found);
                        } catch (Exception ignored) {
                            inOtherProfileCache = null;
                        }
                    }
                } catch (Exception ignored) { }
                final boolean ownerFinal = ownerCache;
                final boolean managedFinal = managedCache;
                final boolean provisioningFinal = provisioningCache;
                final int profileCountFinal = profileCountCache;
                final Boolean inOtherProfileFinal = inOtherProfileCache;
                final String sandboxStatus = sandboxStatusShort(ownerFinal,
                        managedFinal, profileCountFinal, inOtherProfileFinal,
                        provisioningFinal);
                final Set<String> installed = new HashSet<String>();
                final java.util.Map<String, AppItem> byPackage =
                        new java.util.HashMap<String, AppItem>();
                for (AppItem item : loaded) {
                    installed.add(item.packageName);
                    byPackage.put(item.packageName, item);
                }
                int policyCache = DevicePolicyManager.PERMISSION_POLICY_PROMPT;
                boolean shareCache = false;
                boolean clipboardCache = false;
                boolean unknownCache = false;
                try {
                    DevicePolicyManager dpm = dpm();
                    if (dpm != null && ownerFinal) {
                        ComponentName admin = AdminReceiver.component(MainActivity.this);
                        policyCache = dpm.getPermissionPolicy(admin);
                        Bundle restrictions = dpm.getUserRestrictions(admin);
                        if (restrictions != null) {
                            shareCache = restrictions.getBoolean(
                                    UserManager.DISALLOW_SHARE_INTO_MANAGED_PROFILE, false);
                            clipboardCache = restrictions.getBoolean(
                                    UserManager.DISALLOW_CROSS_PROFILE_COPY_PASTE, false);
                            unknownCache = restrictions.getBoolean(
                                    UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES, false);
                        }
                    }
                } catch (Exception ignored) { }
                final int policyFinal = policyCache;
                final boolean shareFinal = shareCache;
                final boolean clipboardFinal = clipboardCache;
                final boolean unknownFinal = unknownCache;
                runUi(new Runnable() {
                    @Override public void run() {
                        appsLoading = false;
                        appsCache = loaded;
                        installedPackages = installed;
                        sandboxStatusCache = sandboxStatus;
                        sandboxOwnerCache = ownerFinal;
                        sandboxManagedCache = managedFinal;
                        sandboxProvisioningCache = provisioningFinal;
                        sandboxProfileCountCache = profileCountFinal;
                        sandboxInOtherProfileCache = inOtherProfileFinal;
                        appsByPackage = byPackage;
                        sandboxPolicyCache = policyFinal;
                        restrictionShareCache = shareFinal;
                        restrictionClipboardCache = clipboardFinal;
                        restrictionUnknownSourcesCache = unknownFinal;
                        if (!editorOpen && !detailOpen
                                && ("Dashboard".equals(section) || "Apps".equals(section)
                                || "Clones".equals(section)
                                || "Extract".equals(section) || "Sandbox".equals(section))) {
                            showSection(section);
                        }
                        if (appsReloadPending) {
                            appsReloadPending = false;
                            loadAppsAsync(true);
                        }
                    }
                });
            }
        });
        if (!submitted) {
            appsLoading = false;
            appsReloadPending = false;
        }
    }

    private static boolean hasNativeLibs(String dir) {
        if (dir == null || dir.length() == 0) return false;
        File[] files = new File(dir).listFiles();
        if (files == null) return false;
        for (File f : files) {
            if (f.getName().endsWith(".so")) return true;
        }
        return false;
    }

    private static long apkSize(AppItem item) {
        long total = 0;
        if (item.sourceDir.length() > 0) total += new File(item.sourceDir).length();
        if (item.splitDirs != null) {
            for (String split : item.splitDirs) total += new File(split).length();
        }
        return total;
    }

    private AppItem findApp(String pkg) {
        java.util.Map<String, AppItem> map = appsByPackage;
        return map == null ? null : map.get(pkg);
    }

    private int countUserApps() {
        if (appsCache == null) return 0;
        int n = 0;
        for (AppItem item : appsCache) if (!item.system) n++;
        return n;
    }

    /** Cached value for rendering; computed on the inventory thread. */
    private String sandboxStatusCached() {
        String cached = sandboxStatusCache;
        return cached == null ? "…" : cached;
    }

    private String sandboxStatusShort(boolean owner, boolean managed,
                                      int profiles, Boolean inOtherProfile,
                                      boolean provisioningAllowed) {
        int state = SandboxState.classify(owner, managed, profiles,
                inOtherProfile, provisioningAllowed);
        switch (state) {
            case SandboxState.OWNER_HERE:
                return "Active (this profile)";
            case SandboxState.MANAGED_NOT_OWNER:
                return "Managed by another owner";
            case SandboxState.OTHER_PROFILE_WITH_CLONEFORGE:
                return "Installed in other profile";
            case SandboxState.OTHER_PROFILE_WITHOUT_CLONEFORGE:
                return "Other profile, no CloneForge";
            case SandboxState.OTHER_PROFILE_UNKNOWN:
                return "Checking other profile";
            default:
                return "Not set up";
        }
    }

    // ---------------------------------------------------------------- dashboard

    private LinearLayout statCard(String value, String label) {
        LinearLayout card = Ui.card(this);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        TextView v = Ui.text(this, value, 24f, Ui.GOLD_BRIGHT, true);
        v.setGravity(Gravity.CENTER);
        card.addView(v);
        TextView l = Ui.text(this, label, 13f, Ui.MUTED, false);
        l.setGravity(Gravity.CENTER);
        card.addView(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(Ui.dp(this, 4), Ui.dp(this, 4), Ui.dp(this, 4), Ui.dp(this, 4));
        card.setLayoutParams(lp);
        return card;
    }

    private void buildDashboard() {
        contentRoot.addView(Ui.title(this, "Dashboard"));
        contentRoot.addView(Ui.body(this,
                "Run a second copy of an app, keep apps apart in an isolated sandbox, "
                        + "or export APK files — all locally on this device."));

        int installed = appsCache == null ? 0 : appsCache.size();
        int user = countUserApps();
        int clones = registry.entries().size();

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.addView(statCard(appsCache == null ? "…" : Ui.num(installed), "Installed apps"));
        row1.addView(statCard(appsCache == null ? "…" : Ui.num(user), "User apps"));
        contentRoot.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        row2.addView(statCard(Ui.num(clones), "Registered clones"));
        row2.addView(statCard(sandboxStatusCached(), "Sandbox"));
        contentRoot.addView(row2);

        LinearLayout storage = Ui.card(this);
        storage.addView(Ui.text(this, "CloneForge storage", 16f, Ui.TEXT, true));
        LinearLayout registryRow = Ui.kv(this, "Registry", "…");
        LinearLayout keysRow = Ui.kv(this, "Signing keys (encrypted)", "…");
        LinearLayout cacheRow = Ui.kv(this, "Cache", "…");
        storage.addView(registryRow);
        storage.addView(keysRow);
        storage.addView(cacheRow);
        contentRoot.addView(storage);
        fillStorageAsync(registryRow, keysRow, cacheRow);

        contentRoot.addView(Ui.sectionTitle(this, "Quick actions"));
        Button pickApk = Ui.button(this, "Clone from APK / .apks file", true);
        pickApk.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { pickApkFile(); }
        });
        contentRoot.addView(pickApk);
        Button browse = Ui.button(this, "Browse installed apps", false);
        browse.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showSection("Apps"); }
        });
        contentRoot.addView(browse);
        Button sandbox = Ui.button(this, "Open the sandbox", false);
        sandbox.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showSection("Sandbox"); }
        });
        contentRoot.addView(sandbox);
        Button extract = Ui.button(this, "Extract an APK", false);
        extract.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showSection("Extract"); }
        });
        contentRoot.addView(extract);

        contentRoot.addView(Ui.sectionTitle(this, "Compatibility at a glance"));
        LinearLayout compat = Ui.card(this);
        compat.addView(Ui.body(this,
                "A clone is a rebuilt, re-signed copy with a new package name. Apps that check "
                        + "their own signature, package name, or installer may refuse to run as "
                        + "clones. Split-APK apps are cloned as a whole set — base plus every "
                        + "split, rewritten with one clone identity and installed together — "
                        + "but signature and integrity checks inside the app may still refuse. "
                        + "The clone editor scores each app before building and lists concrete "
                        + "warnings. The sandbox keeps the original signature, so it is the "
                        + "safer home for apps that verify themselves. Clones have separate "
                        + "data and cannot read the original app's private storage."));
        contentRoot.addView(compat);

        contentRoot.addView(Ui.sectionTitle(this, "Recent clones"));
        List<Registry.Entry> entries = registry.entries();
        if (entries.isEmpty()) {
            LinearLayout empty = Ui.card(this);
            empty.addView(Ui.body(this,
                    "No clones yet. Pick an installed app or an APK file to create your first clone."));
            contentRoot.addView(empty);
        } else {
            int shown = 0;
            for (Registry.Entry e : entries) {
                if (shown++ >= 5) break;
                contentRoot.addView(cloneRow(e, false));
            }
            Button all = Ui.button(this, "View all clones", false);
            all.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { showSection("Clones"); }
            });
            contentRoot.addView(all);
        }
    }

    // ---------------------------------------------------------------- apps list

    private List<AppItem> filteredApps() {
        List<AppItem> out = new ArrayList<AppItem>();
        if (appsCache == null) return out;
        String q = searchQuery.trim().toLowerCase(Locale.US);
        for (AppItem item : appsCache) {
            if (appFilter == 1 && item.system) continue;
            if (appFilter == 2 && !item.system) continue;
            if (q.length() > 0
                    && !item.label.toLowerCase(Locale.US).contains(q)
                    && !item.packageName.toLowerCase(Locale.US).contains(q)) continue;
            out.add(item);
        }
        Collections.sort(out, new Comparator<AppItem>() {
            @Override public int compare(AppItem a, AppItem b) {
                if (appSort == 1) return Long.compare(b.sizeBytes, a.sizeBytes);
                if (appSort == 2) return Long.compare(b.lastUpdate, a.lastUpdate);
                return a.label.compareToIgnoreCase(b.label);
            }
        });
        return out;
    }

    private void buildApps() {
        contentRoot.addView(Ui.title(this, "Apps"));
        contentRoot.addView(Ui.body(this,
                "Tap an app for details, cloning, extraction and sandbox actions."));

        final EditText search = Ui.input(this, "Search by name or package", searchQuery);
        search.setInputType(InputType.TYPE_CLASS_TEXT);
        contentRoot.addView(search);

        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        String[] filters = {"All", "User", "System"};
        for (int i = 0; i < filters.length; i++) {
            final int value = i;
            Button chip = Ui.chip(this, filters[i], appFilter == i);
            chip.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    appFilter = value;
                    showSection("Apps");
                }
            });
            chips.addView(chip);
        }
        contentRoot.addView(chips);

        LinearLayout sortRow = new LinearLayout(this);
        sortRow.setOrientation(LinearLayout.HORIZONTAL);
        sortRow.setGravity(Gravity.CENTER_VERTICAL);
        sortRow.addView(Ui.text(this, "Sort by  ", 14f, Ui.MUTED, true));
        Spinner spinner = new Spinner(this);
        ArrayAdapter<String> adapter = new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_item,
                new String[]{"Name", "Size (largest first)", "Recently updated"});
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinner.setAdapter(adapter);
        spinner.setSelection(appSort);
        spinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                if (pos != appSort) {
                    appSort = pos;
                    showSection("Apps");
                }
            }
            @Override public void onNothingSelected(AdapterView<?> parent) { }
        });
        sortRow.addView(spinner, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        contentRoot.addView(sortRow);

        final LinearLayout listBox = new LinearLayout(this);
        listBox.setOrientation(LinearLayout.VERTICAL);
        contentRoot.addView(listBox);
        renderAppRows(listBox);

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void afterTextChanged(Editable s) {
                searchQuery = s.toString();
                renderAppRows(listBox);
            }
        });

        if (appsCache == null) loadAppsAsync(false);
    }

    private void renderAppRows(LinearLayout listBox) {
        listBox.removeAllViews();
        if (appsCache == null) {
            LinearLayout loading = Ui.card(this);
            ProgressBar bar = new ProgressBar(this);
            loading.setGravity(Gravity.CENTER_HORIZONTAL);
            loading.addView(bar);
            loading.addView(Ui.body(this, "Loading installed apps…"));
            listBox.addView(loading);
            return;
        }
        List<AppItem> items = filteredApps();
        listBox.addView(Ui.text(this, Ui.num(items.size()) + " apps", 13f, Ui.FAINT, true));
        if (items.isEmpty()) {
            LinearLayout empty = Ui.card(this);
            empty.addView(Ui.body(this, "No apps match this filter and search."));
            listBox.addView(empty);
            return;
        }
        int shown = 0;
        for (AppItem item : items) {
            if (shown++ >= MAX_RENDERED_ROWS) break;
            listBox.addView(appRow(item, true));
        }
        if (items.size() > MAX_RENDERED_ROWS) {
            listBox.addView(Ui.body(this,
                    "Showing the first " + MAX_RENDERED_ROWS + " matches. "
                            + "Use search to narrow the list."));
        }
    }

    private LinearLayout appRow(final AppItem item, boolean openDetail) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackground(Ui.pressable(this, Ui.SURFACE, Ui.SURFACE2, Ui.STROKE, 14f));
        row.setPadding(Ui.dp(this, 12), Ui.dp(this, 10), Ui.dp(this, 12), Ui.dp(this, 10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, Ui.dp(this, 4), 0, Ui.dp(this, 4));
        row.setLayoutParams(lp);

        ImageView icon = new ImageView(this);
        if (item.icon != null) {
            icon.setImageDrawable(item.icon);
        } else {
            icon.setImageResource(android.R.drawable.sym_def_app_icon);
        }
        row.addView(icon, new LinearLayout.LayoutParams(Ui.dp(this, 48), Ui.dp(this, 48)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(Ui.dp(this, 12), 0, Ui.dp(this, 4), 0);
        TextView name = Ui.text(this, item.label, 16f, Ui.TEXT, true);
        name.setSingleLine(true);
        name.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(name);
        TextView pkg = Ui.text(this, item.packageName, 12f, Ui.FAINT, false);
        pkg.setSingleLine(true);
        pkg.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(pkg);
        texts.addView(Ui.text(this,
                "v" + (item.versionName.length() == 0 ? "?" : item.versionName)
                        + "  ·  " + Ui.bytes(item.sizeBytes), 13f, Ui.MUTED, false));
        LinearLayout badges = new LinearLayout(this);
        badges.setOrientation(LinearLayout.HORIZONTAL);
        if (item.splitDirs != null && item.splitDirs.length > 0) {
            badges.addView(Ui.badge(this, "SPLIT ×" + item.splitDirs.length, Ui.RED_BRIGHT));
        }
        if (item.hasNative) badges.addView(Ui.badge(this, "NATIVE", Ui.GOLD_BRIGHT));
        if (item.system) badges.addView(Ui.badge(this, "SYSTEM", Ui.MUTED));
        if (registry.isClone(item.packageName)) {
            badges.addView(Ui.badge(this, "CLONE", Ui.GREEN));
        }
        if (!item.enabled) badges.addView(Ui.badge(this, "DISABLED", Ui.RED_BRIGHT));
        if (badges.getChildCount() > 0) texts.addView(badges);
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        if (openDetail) {
            row.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { showAppDetail(item); }
            });
        }
        return row;
    }

    // ---------------------------------------------------------------- app detail

    private void showAppDetail(final AppItem item) {
        if (destroyed) return;
        detailOpen = true;
        editorOpen = false;
        if (!item.detailLoaded) {
            // Permissions, installer and dangerous-permission flags are
            // PackageManager IPC; fetch them off the main thread instead
            // of blocking the tap that opened this screen.
            topSub.setText("Apps — " + item.label);
            contentRoot.removeAllViews();
            scrollView.scrollTo(0, 0);
            LinearLayout loading = Ui.card(this);
            loading.setGravity(Gravity.CENTER_HORIZONTAL);
            loading.addView(new ProgressBar(this));
            loading.addView(Ui.body(this, "Loading app details…"));
            contentRoot.addView(loading);
            submit(new Runnable() {
                @Override public void run() {
                    try {
                        PackageInfo pi = getPackageManager().getPackageInfo(
                                item.packageName, PackageManager.GET_PERMISSIONS);
                        item.permissions = pi.requestedPermissions;
                    } catch (Exception ignored) { }
                    try {
                        String installer;
                        if (Build.VERSION.SDK_INT >= 30) {
                            installer = getPackageManager()
                                    .getInstallSourceInfo(item.packageName)
                                    .getInstallingPackageName();
                        } else {
                            installer = getPackageManager()
                                    .getInstallerPackageName(item.packageName);
                        }
                        item.installer = installer == null ? "" : installer;
                    } catch (Exception ignored) { }
                    List<String> perms = new ArrayList<String>();
                    if (item.permissions != null) {
                        Collections.addAll(perms, item.permissions);
                    }
                    item.dangerousPermissions.clear();
                    item.dangerousPermissions.addAll(computeDangerousPermissions(perms));
                    item.detailLoaded = true;
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (detailOpen && !editorOpen) renderAppDetail(item);
                        }
                    });
                }
            });
            return;
        }
        renderAppDetail(item);
    }

    private void renderAppDetail(final AppItem item) {
        detailOpen = true;
        editorOpen = false;
        topSub.setText("Apps — " + item.label);
        contentRoot.removeAllViews();
        scrollView.scrollTo(0, 0);

        LinearLayout header = Ui.card(this);
        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        ImageView icon = new ImageView(this);
        if (item.icon != null) {
            icon.setImageDrawable(item.icon);
        } else {
            icon.setImageResource(android.R.drawable.sym_def_app_icon);
        }
        headerRow.addView(icon, new LinearLayout.LayoutParams(Ui.dp(this, 64), Ui.dp(this, 64)));
        LinearLayout headerTexts = new LinearLayout(this);
        headerTexts.setOrientation(LinearLayout.VERTICAL);
        headerTexts.setPadding(Ui.dp(this, 14), 0, 0, 0);
        headerTexts.addView(Ui.text(this, item.label, 20f, Ui.TEXT, true));
        TextView pkg = Ui.text(this, item.packageName, 13f, Ui.FAINT, false);
        pkg.setTextIsSelectable(true);
        headerTexts.addView(pkg);
        headerRow.addView(headerTexts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(headerRow);
        contentRoot.addView(header);

        // Permissions + installer were fetched off the main thread by
        // showAppDetail before this render.
        String[] permissions = item.permissions;
        String installer = item.installer == null ? "" : item.installer;

        LinearLayout info = Ui.card(this);
        info.addView(Ui.kv(this, "Version", item.versionName + " (" + Ui.num(item.versionCode) + ")"));
        info.addView(Ui.kv(this, "Size", Ui.bytes(item.sizeBytes)));
        info.addView(Ui.kv(this, "Target SDK", Ui.num(item.targetSdk)));
        info.addView(Ui.kv(this, "Minimum SDK", Ui.num(item.minSdk)));
        info.addView(Ui.kv(this, "Installer", installer.length() == 0 ? "Unknown / sideloaded" : installer));
        info.addView(Ui.kv(this, "First installed", Ui.date(item.firstInstall)));
        info.addView(Ui.kv(this, "Last updated", Ui.date(item.lastUpdate)));
        info.addView(Ui.kv(this, "Type", item.system ? "System app" : "User app"));
        info.addView(Ui.kv(this, "Native code", item.hasNative ? "Yes" : "No"));
        info.addView(Ui.kv(this, "Base APK", item.sourceDir));
        contentRoot.addView(info);

        if (item.splitDirs != null && item.splitDirs.length > 0) {
            contentRoot.addView(Ui.sectionTitle(this, "Split APKs (" + item.splitDirs.length + ")"));
            LinearLayout splits = Ui.card(this);
            splits.addView(Ui.body(this,
                    "This app is installed as a base APK plus split APKs. CloneForge clones "
                            + "the whole set together: base and every split are rewritten with "
                            + "one clone identity, signed with the clone's key, and installed "
                            + "in a single install, so nothing is left out. Apps that verify "
                            + "their signature or integrity may still refuse to run as clones; "
                            + "the sandbox keeps the original signature instead."));
            for (int i = 0; i < item.splitDirs.length; i++) {
                long splitBytes = item.splitSizes != null && i < item.splitSizes.length
                        ? item.splitSizes[i] : 0L;
                TextView t = Ui.text(this, new File(item.splitDirs[i]).getName()
                        + "  ·  " + Ui.bytes(splitBytes), 13f, Ui.MUTED, false);
                t.setPadding(0, Ui.dp(this, 3), 0, Ui.dp(this, 3));
                splits.addView(t);
            }
            contentRoot.addView(splits);
        }

        contentRoot.addView(Ui.sectionTitle(this,
                "Permissions (" + (permissions == null ? 0 : permissions.length) + ")"));
        LinearLayout perms = Ui.card(this);
        if (permissions == null || permissions.length == 0) {
            perms.addView(Ui.body(this, "This app requests no permissions."));
        } else {
            List<String> sorted = new ArrayList<String>();
            Collections.addAll(sorted, permissions);
            Collections.sort(sorted);
            for (String p : sorted) {
                boolean dangerous = item.dangerousPermissions.contains(p);
                TextView t = Ui.text(this, (dangerous ? "⚠ " : "• ") + p
                        + (dangerous ? "  (dangerous)" : ""), 13f,
                        dangerous ? Ui.RED_BRIGHT : Ui.MUTED, dangerous);
                t.setPadding(0, Ui.dp(this, 3), 0, Ui.dp(this, 3));
                perms.addView(t);
            }
        }
        contentRoot.addView(perms);

        contentRoot.addView(Ui.sectionTitle(this, "Actions"));
        Button clone = Ui.button(this, "Clone this app", true);
        clone.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startCloneFromInstalled(item, null); }
        });
        contentRoot.addView(clone);

        Button launch = Ui.button(this, "Launch", false);
        launch.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { launchPackage(item.packageName); }
        });
        contentRoot.addView(launch);

        Button settings = Ui.button(this, "App settings", false);
        settings.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openAppSettings(item.packageName); }
        });
        contentRoot.addView(settings);

        Button extract = Ui.button(this,
                item.splitDirs != null && item.splitDirs.length > 0
                        ? "Extract .apks bundle" : "Extract APK", false);
        extract.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startExtract(item); }
        });
        contentRoot.addView(extract);

        Button sandbox = Ui.button(this, "Add to sandbox", false);
        sandbox.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { addToSandbox(item.packageName); }
        });
        contentRoot.addView(sandbox);

        if (!item.system) {
            Button uninstall = Ui.dangerButton(this, "Uninstall…");
            uninstall.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { requestUninstall(item.packageName); }
            });
            contentRoot.addView(uninstall);
        }

        Button back = Ui.button(this, "Back to apps", false);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                detailOpen = false;
                showSection("Apps");
            }
        });
        contentRoot.addView(back);
        animateContentIn();
    }

    // ---------------------------------------------------------------- clone flow

    private void pickApkFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/vnd.android.package-archive", "application/octet-stream"});
        try {
            startActivityForResult(intent, REQ_PICK_APK);
        } catch (Exception e) {
            toast("No file picker is available on this device.");
        }
    }

    private void startCloneFromInstalled(final AppItem item, final Registry.Entry prefill) {
        // Installed split apps clone as a full set: base first, then
        // every split, all rewritten with one clone identity and
        // installed together. Rebuilding only the base would create a
        // broken clone, so a missing part fails closed here.
        final List<File> files = new ArrayList<File>();
        files.add(new File(item.sourceDir));
        if (item.splitDirs != null) {
            for (String split : item.splitDirs) files.add(new File(split));
        }
        long totalBytes = 0;
        for (File file : files) {
            if (!file.isFile()) {
                infoDialog("Inspection failed",
                        "CloneForge could not find every part of this app (missing "
                                + file.getName() + "), so it will not clone an "
                                + "incomplete set. Reinstall the app, or use the "
                                + "sandbox, which runs the installed app unchanged.");
                return;
            }
            totalBytes += file.length();
        }
        if (totalBytes > MAX_APK_BYTES) {
            infoDialog("Inspection failed",
                    "This app's APK set is larger than the 1.5 GB safety limit, "
                            + "so CloneForge will not clone it. The sandbox can "
                            + "still run the installed app unchanged.");
            return;
        }
        final boolean splitSet = files.size() > 1;
        final int seq = importSeq.incrementAndGet();
        final AtomicBoolean jobCancel = new AtomicBoolean(false);
        importCancel = jobCancel;
        final int dialogGen = showProgressDialog("Inspecting " + item.label, jobCancel);
        submit(new Runnable() {
            @Override public void run() {
                try {
                    final ApkInfo info;
                    final List<File> splitFiles;
                    if (splitSet) {
                        // inspectSet validates the set (one package, one
                        // base, matching splits) and returns base first.
                        info = aggregateSetInfo(ApkTransformer.inspectSet(files));
                        splitFiles = files;
                    } else {
                        info = ApkTransformer.inspect(files.get(0));
                        splitFiles = null;
                    }
                    final Set<String> dangerous =
                            computeDangerousPermissions(info.permissions);
                    if (jobCancel.get() || seq != importSeq.get()) {
                        dismissProgressDialog(dialogGen);
                        return;
                    }
                    dismissProgressDialog(dialogGen);
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (seq != importSeq.get()) return;
                            openCloneEditor(files.get(0), "installed", info, prefill,
                                    splitSet, dangerous, splitFiles);
                        }
                    });
                } catch (final Exception e) {
                    dismissProgressDialog(dialogGen);
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (!jobCancel.get() && seq == importSeq.get()) {
                                infoDialog("Inspection failed",
                                        "CloneForge could not read this "
                                                + (splitSet ? "split APK set" : "APK")
                                                + ", so no clone was started.\n\n"
                                                + safeMessage(e));
                            }
                        }
                    });
                }
            }
        });
    }

    /**
     * Display facts for a whole split set: the base APK's identity with
     * size and entry count summed over the set and permissions, native
     * ABIs, and native-code presence unioned across base and splits.
     * {@code splitNames} stays empty — the set as a whole is a complete
     * app, not a lone split — and {@code entryNames} is not aggregated
     * (nothing displays it, and the union would be large).
     */
    private static ApkInfo aggregateSetInfo(List<ApkInfo> infos) throws IOException {
        if (infos == null || infos.isEmpty() || infos.get(0) == null) {
            throw new IOException("The split APK set could not be inspected.");
        }
        ApkInfo base = infos.get(0);
        ApkInfo aggregate = new ApkInfo();
        aggregate.packageName = base.packageName;
        aggregate.label = base.label;
        aggregate.versionName = base.versionName;
        aggregate.versionCode = base.versionCode;
        aggregate.sha256 = base.sha256;
        Set<String> permissions = new LinkedHashSet<String>();
        Set<String> nativeAbis = new LinkedHashSet<String>();
        for (ApkInfo info : infos) {
            if (info == null) continue;
            aggregate.sizeBytes += info.sizeBytes;
            aggregate.entryCount += info.entryCount;
            if (info.permissions != null) permissions.addAll(info.permissions);
            if (info.nativeAbis != null) nativeAbis.addAll(info.nativeAbis);
            if (info.hasNativeCode) aggregate.hasNativeCode = true;
        }
        aggregate.permissions.addAll(permissions);
        aggregate.nativeAbis.addAll(nativeAbis);
        return aggregate;
    }

    /** True when the editor holds one split file with no base to clone. */
    private static boolean isLoneSplit(EditorState st) {
        return st != null
                && (st.splitFiles == null || st.splitFiles.isEmpty())
                && st.info != null
                && st.info.splitNames != null
                && !st.info.splitNames.isEmpty();
    }

    private void handlePickedApk(final Uri uri) {
        // The import copies into the cache: register as a cache user
        // before touching it, or a queued cache clear could delete the
        // imported APK/bundle mid-import (F3). Released exactly once:
        // on failure here, or in the UI hand-off after the editor has
        // opened on the imported files (clearing keeps an open
        // editor's source, but only once the editor exists).
        if (!beginCacheUse()) {
            toast("Wait for the cache to finish clearing, then pick "
                    + "the file again.");
            return;
        }
        final AtomicBoolean cacheUseHeld = new AtomicBoolean(true);
        final Runnable releaseCacheUse = new Runnable() {
            @Override public void run() {
                if (cacheUseHeld.compareAndSet(true, false)) endCacheUse();
            }
        };
        final int seq = importSeq.incrementAndGet();
        final AtomicBoolean jobCancel = new AtomicBoolean(false);
        importCancel = jobCancel;
        final int dialogGen = showProgressDialog("Importing APK", jobCancel);
        boolean submitted = submit(new Runnable() {
            @Override public void run() {
                // Copy to a temp name first: writing straight to
                // imported.apk truncated the previous import before the
                // new one was known good, and a cancelled copy left a
                // partial APK where a complete one had been.
                File tmp = new File(getCacheDir(),
                        "imported-" + System.nanoTime() + ".apk.tmp");
                final File dest = new File(getCacheDir(), "imported.apk");
                // Set only on the .apks bundle path; cleaned up on any
                // failure so a rejected bundle leaves no extracted set.
                File bundleDir = null;
                try {
                    long declaredSize = -1;
                    String displayName = "picked.apk";
                    Cursor cursor = getContentResolver().query(uri,
                            new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE},
                            null, null, null);
                    if (cursor != null) {
                        try {
                            if (cursor.moveToFirst()) {
                                int nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                                int sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE);
                                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                                    displayName = cursor.getString(nameIdx);
                                }
                                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                                    declaredSize = cursor.getLong(sizeIdx);
                                }
                            }
                        } finally {
                            cursor.close();
                        }
                    }
                    if (declaredSize > MAX_APK_BYTES) {
                        throw new IOException("This file is larger than the 1.5 GB safety limit.");
                    }
                    if (declaredSize > 0 && getCacheDir().getUsableSpace()
                            < declaredSize + 16L * 1024L * 1024L) {
                        throw new IOException("Not enough free storage to "
                                + "copy this file into the cache. Free some "
                                + "space and try again.");
                    }
                    InputStream in = getContentResolver().openInputStream(uri);
                    if (in == null) throw new IOException("Could not open the selected file.");
                    copyStream(in, new FileOutputStream(tmp), declaredSize, jobCancel,
                            new ProgressListener() {
                                @Override public void onProgress(int percent, String message) {
                                    updateProgressDialog(dialogGen, percent,
                                            "Copying " + "APK into cache… " + percent + "%");
                                }
                            });
                    if (jobCancel.get() || seq != importSeq.get()) {
                        throw new IOException("Cancelled.");
                    }
                    updateProgressDialog(dialogGen, -1, "Inspecting " + displayName + "…");
                    if (isApksBundle(tmp)) {
                        // A .apks bundle: no root AndroidManifest.xml,
                        // but .apk entries inside. Extract the whole set
                        // and clone it together, exactly like an
                        // installed split app.
                        bundleDir = new File(getCacheDir(),
                                "bundle-" + System.nanoTime());
                        if (!bundleDir.mkdirs()) {
                            throw new IOException(
                                    "Could not prepare cache space for the bundle.");
                        }
                        final List<File> files =
                                ApkTransformer.extractBundle(tmp, bundleDir);
                        if (files == null || files.isEmpty()) {
                            throw new IOException(
                                    "This bundle contains no APK files.");
                        }
                        long totalBytes = 0;
                        for (File file : files) {
                            if (file == null || !file.isFile()) {
                                throw new IOException(
                                        "This bundle could not be extracted completely.");
                            }
                            totalBytes += file.length();
                        }
                        if (totalBytes > MAX_APK_BYTES) {
                            throw new IOException("This bundle's APK set is larger "
                                    + "than the 1.5 GB safety limit.");
                        }
                        final boolean splitSet = files.size() > 1;
                        final ApkInfo info = splitSet
                                ? aggregateSetInfo(ApkTransformer.inspectSet(files))
                                : ApkTransformer.inspect(files.get(0));
                        final Set<String> dangerous =
                                computeDangerousPermissions(info.permissions);
                        if (jobCancel.get() || seq != importSeq.get()) {
                            throw new IOException("Cancelled.");
                        }
                        if (!PackageNames.isValid(info.packageName)) {
                            // Fail here so the extracted set is cleaned
                            // up instead of leaking into the cache.
                            throw new IOException("This bundle declares an invalid "
                                    + "package name"
                                    + (info.packageName == null
                                            ? "." : ": " + info.packageName));
                        }
                        tmp.delete();
                        dismissProgressDialog(dialogGen);
                        final List<File> splitFiles = splitSet ? files : null;
                        final File bundleDirFinal = bundleDir;
                        runUi(new Runnable() {
                            @Override public void run() {
                                try {
                                    if (seq != importSeq.get()) {
                                        // Superseded import: its extracted
                                        // set must not leak or open.
                                        submit(new Runnable() {
                                            @Override public void run() {
                                                deleteRecursive(bundleDirFinal);
                                            }
                                        });
                                        return;
                                    }
                                    openCloneEditor(files.get(0), "bundle",
                                            info, null, splitSet, dangerous,
                                            splitFiles);
                                } finally {
                                    releaseCacheUse.run();
                                }
                            }
                        });
                        return;
                    }
                    final ApkInfo info = ApkTransformer.inspect(tmp);
                    final Set<String> dangerous =
                            computeDangerousPermissions(info.permissions);
                    if (jobCancel.get() || seq != importSeq.get()) {
                        throw new IOException("Cancelled.");
                    }
                    dest.delete();
                    if (!tmp.renameTo(dest)) {
                        throw new IOException("Could not store the imported APK.");
                    }
                    dismissProgressDialog(dialogGen);
                    runUi(new Runnable() {
                        @Override public void run() {
                            try {
                                if (seq != importSeq.get()) return;
                                openCloneEditor(dest, "file", info, null,
                                        false, dangerous, null);
                            } finally {
                                releaseCacheUse.run();
                            }
                        }
                    });
                } catch (final Exception e) {
                    releaseCacheUse.run();
                    tmp.delete();
                    if (bundleDir != null) deleteRecursive(bundleDir);
                    dismissProgressDialog(dialogGen);
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (!jobCancel.get() && seq == importSeq.get()) {
                                infoDialog("Import failed", safeMessage(e));
                            }
                        }
                    });
                }
            }
        });
        if (!submitted) {
            releaseCacheUse.run();
            dismissProgressDialog(dialogGen);
            toast("Import could not start. Try again.");
        }
    }

    /**
     * A picked file is an .apks bundle when it is a ZIP with no root
     * AndroidManifest.xml (so it is not itself an APK) but with .apk
     * entries inside. Anything unreadable as a ZIP is not a bundle; the
     * single-APK inspect then reports the real error.
     */
    private static boolean isApksBundle(File file) {
        ZipFile zip = null;
        try {
            zip = new ZipFile(file);
            boolean hasApkEntry = false;
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if ("AndroidManifest.xml".equals(name)) return false;
                if (name.toLowerCase(Locale.US).endsWith(".apk")) {
                    hasApkEntry = true;
                }
            }
            return hasApkEntry;
        } catch (Exception e) {
            return false;
        } finally {
            if (zip != null) {
                try { zip.close(); } catch (Exception ignored) { }
            }
        }
    }

    private void openCloneEditor(File source, String sourceKind, ApkInfo info,
                                 Registry.Entry prefill, boolean splitInstalled,
                                 Set<String> dangerousPermissions,
                                 List<File> splitFiles) {
        if (info == null || !PackageNames.isValid(info.packageName)) {
            infoDialog("Invalid package",
                    "This APK declares an invalid package name"
                            + (info == null || info.packageName == null
                                    ? "." : ": " + info.packageName)
                            + "\n\nCloneForge cannot clone it safely.");
            return;
        }
        editor = new EditorState();
        editor.sourceFile = source;
        editor.sourceKind = sourceKind;
        editor.splitFiles = splitFiles;
        editor.info = info;
        editor.prefill = prefill;
        editor.splitInstalled = splitInstalled;
        if (dangerousPermissions != null) {
            editor.dangerousPermissions.addAll(dangerousPermissions);
        }
        if (prefill != null) {
            editor.label = prefill.label;
            editor.clonePackage = prefill.clonePackage;
            editor.harden = prefill.harden;
            editor.removed.addAll(prefill.removedPermissions);
            editor.badge = "";
            if (prefill.customIcon) {
                byte[] stored = readStoredCloneIcon(prefill.clonePackage);
                Bitmap decoded = stored == null ? null
                        : BitmapFactory.decodeByteArray(stored, 0,
                                stored.length);
                if (stored != null && decoded != null) {
                    editor.customIconPng = stored;
                    editor.customIconBitmap = decoded;
                } else {
                    // Registry says a custom icon was used but the
                    // private image is gone (registry import, cleared
                    // data). Rebuild keeps the original icon unless
                    // the user picks an image again; never fail.
                    editor.customIconMissing = true;
                }
            }
        } else {
            String baseLabel = info.label != null && info.label.length() > 0
                    ? info.label : info.packageName;
            editor.label = baseLabel;
            editor.badge = "2";
            editor.attempt = 1;
            try {
                editor.clonePackage = PackageNames.suggestClone(info.packageName, editor.attempt);
            } catch (RuntimeException e) {
                infoDialog("Invalid package", safeMessage(e));
                return;
            }
            // Skip suggestions that collide with an installed package.
            int guard = 0;
            while (editor.clonePackage != null && isInstalled(editor.clonePackage) && guard++ < 50) {
                editor.attempt++;
                editor.clonePackage = PackageNames.suggestClone(info.packageName, editor.attempt);
            }
        }
        editor.snapshotInitial();
        renderCloneEditor();
    }

    private void renderCloneEditor() {
        editorOpen = true;
        detailOpen = false;
        final EditorState st = editor;
        final ApkInfo info = st.info;
        topSub.setText("Clone — " + (info.label == null ? info.packageName : info.label));
        contentRoot.removeAllViews();
        scrollView.scrollTo(0, 0);
        contentRoot.addView(Ui.title(this, st.prefill != null ? "Rebuild clone" : "Create clone"));

        LinearLayout source = Ui.card(this);
        source.addView(Ui.text(this,
                info.label == null || info.label.length() == 0 ? info.packageName : info.label,
                18f, Ui.TEXT, true));
        source.addView(Ui.kv(this, "Original package", info.packageName));
        source.addView(Ui.kv(this, "Version",
                (info.versionName == null ? "" : info.versionName)
                        + " (" + Ui.num(info.versionCode) + ")"));
        final boolean splitSet = st.splitFiles != null && st.splitFiles.size() > 1;
        source.addView(Ui.kv(this, splitSet ? "Total size (whole set)" : "APK size",
                Ui.bytes(info.sizeBytes)));
        source.addView(Ui.kv(this, "Entries", Ui.num(info.entryCount)));
        source.addView(Ui.kv(this, "Native code", info.hasNativeCode
                ? "Yes" + (info.nativeAbis == null || info.nativeAbis.isEmpty()
                        ? "" : " (" + joinList(info.nativeAbis) + ")") : "No"));
        String sourceText;
        if (splitSet && "bundle".equals(st.sourceKind)) {
            sourceText = ".apks bundle — base + " + (st.splitFiles.size() - 1)
                    + " split APKs";
        } else if (splitSet) {
            sourceText = "Installed base + " + (st.splitFiles.size() - 1)
                    + " split APKs";
        } else if ("bundle".equals(st.sourceKind)) {
            sourceText = ".apks bundle you picked";
        } else if ("file".equals(st.sourceKind)) {
            sourceText = "APK file you picked";
        } else {
            sourceText = "Installed base APK";
        }
        source.addView(Ui.kv(this, "Source", sourceText));
        if (info.sha256 != null && info.sha256.length() > 0) {
            source.addView(Ui.kv(this, "SHA-256", info.sha256));
        }
        contentRoot.addView(source);

        if (splitSet) {
            LinearLayout splitCard = Ui.card(this);
            splitCard.addView(Ui.text(this, "Split APK set — cloned together",
                    16f, Ui.GOLD_BRIGHT, true));
            splitCard.addView(Ui.body(this,
                    "The whole set is cloned with one identity: the base APK and all "
                            + (st.splitFiles.size() - 1) + " split APKs are rewritten "
                            + "with the clone package name, signed with the clone's key, "
                            + "and installed together in a single install. Nothing is "
                            + "merged or left out. The clone is still re-signed, so "
                            + "signature, licensing, and integrity checks inside the app "
                            + "may refuse to run; the sandbox keeps the original "
                            + "signature if that happens."));
            contentRoot.addView(splitCard);
        } else if (isLoneSplit(st)) {
            LinearLayout warn = Ui.card(this);
            warn.addView(Ui.text(this, "This file is a split APK", 16f, Ui.RED_BRIGHT, true));
            warn.addView(Ui.body(this,
                    "This file declares itself as a split (" + joinList(info.splitNames)
                            + "), not a standalone app. A lone split cannot be cloned: "
                            + "it has no base APK and will not run on its own, so building "
                            + "is disabled. Clone the installed app instead (CloneForge "
                            + "clones its whole split set together), pick a full .apks "
                            + "bundle containing base and splits, or use the sandbox for "
                            + "the installed app."));
            contentRoot.addView(warn);
        }

        // Compatibility
        final LinearLayout compatCard = Ui.card(this);
        contentRoot.addView(Ui.sectionTitle(this, "Compatibility"));
        contentRoot.addView(compatCard);
        renderCompatibility(compatCard, st);

        // Identity
        contentRoot.addView(Ui.sectionTitle(this, "Clone identity"));
        LinearLayout identity = Ui.card(this);
        identity.addView(Ui.text(this, "Clone name", 14f, Ui.MUTED, true));
        final EditText labelInput = Ui.input(this, "Name shown on the home screen", st.label);
        identity.addView(labelInput);
        identity.addView(Ui.text(this, "Badge (added after the name)", 14f, Ui.MUTED, true));
        final EditText badgeInput = Ui.input(this, "For example: 2, Work, Private", st.badge);
        identity.addView(badgeInput);
        // Track edits live so Back/navigation can tell whether unsaved
        // changes would actually be lost.
        labelInput.addTextChangedListener(simpleWatcher(new Runnable() {
            @Override public void run() {
                st.label = Ui.trim(labelInput.getText().toString(), 80);
            }
        }));
        badgeInput.addTextChangedListener(simpleWatcher(new Runnable() {
            @Override public void run() {
                st.badge = Ui.trim(badgeInput.getText().toString(), 24);
            }
        }));
        identity.addView(Ui.body(this,
                "The badge is appended to the clone name so you can tell copies apart. "
                        + "Leave it empty for no badge."));
        identity.addView(Ui.divider(this));
        identity.addView(Ui.text(this, "Clone icon", 14f, Ui.MUTED, true));
        LinearLayout iconRow = new LinearLayout(this);
        iconRow.setOrientation(LinearLayout.HORIZONTAL);
        iconRow.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        iconRow.setGravity(Gravity.CENTER_VERTICAL);
        editorIconPreview = new ImageView(this);
        editorIconPreview.setContentDescription("Clone icon preview");
        editorIconPreview.setScaleType(ImageView.ScaleType.CENTER_CROP);
        editorIconPreview.setBackground(Ui.rounded(Ui.SURFACE, Ui.STROKE, 14f, this));
        iconRow.addView(editorIconPreview,
                new LinearLayout.LayoutParams(Ui.dp(this, 72), Ui.dp(this, 72)));
        LinearLayout iconTexts = new LinearLayout(this);
        iconTexts.setOrientation(LinearLayout.VERTICAL);
        iconTexts.setPadding(Ui.dp(this, 14), 0, 0, 0);
        editorIconStatus = Ui.body(this, "");
        iconTexts.addView(editorIconStatus);
        iconTexts.addView(Ui.body(this,
                "Pick any photo or image. It is centre-cropped to a square "
                        + "and previewed here; launcher masks may crop its edges. "
                        + "Some apps use vector-only icons that cannot be "
                        + "replaced safely; the build then stops with an "
                        + "explanation instead of producing a broken clone."));
        iconRow.addView(iconTexts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        identity.addView(iconRow);
        Button pickIcon = Ui.button(this, "Choose custom icon…", false);
        pickIcon.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { pickCustomIcon(); }
        });
        identity.addView(pickIcon);
        editorIconResetButton = Ui.button(this, "Use original icon", false);
        editorIconResetButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                // Invalidate any icon decode still in flight, or it
                // would re-apply the icon the user just reset.
                iconPickSeq.incrementAndGet();
                st.customIconPng = null;
                st.customIconBitmap = null;
                st.customIconMissing = false;
                updateEditorIconPreview(st);
            }
        });
        identity.addView(editorIconResetButton);
        updateEditorIconPreview(st);
        identity.addView(Ui.divider(this));
        identity.addView(Ui.text(this, "Clone package name", 14f, Ui.MUTED, true));
        final EditText packageInput = Ui.input(this, "com.example.app.clone", st.clonePackage);
        packageInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        identity.addView(packageInput);
        final TextView packageStatus = Ui.body(this, "");
        identity.addView(packageStatus);
        Button regenerate = Ui.button(this, "Generate another package name", false);
        identity.addView(regenerate);
        identity.addView(Ui.body(this,
                "Generated names keep the same length as the original package name, which "
                        + "helps apps that store fixed-length references. You can also type "
                        + "your own; it must differ from the original and not be installed already."));
        contentRoot.addView(identity);

        final Runnable validatePackage = new Runnable() {
            @Override public void run() {
                String candidate = packageInput.getText().toString().trim();
                st.clonePackage = candidate;
                String error = PackageNames.validateClone(info.packageName, candidate);
                if (error == null && !PackageNames.isValid(candidate)) {
                    error = "This is not a valid package name.";
                }
                if (error == null && isInstalled(candidate)
                        && (st.prefill == null || !candidate.equals(st.prefill.clonePackage))) {
                    error = "A package with this name is already installed.";
                }
                editorPackageValid = error == null;
                if (error == null) {
                    packageStatus.setText("✓ Package name is available.");
                    packageStatus.setTextColor(Ui.GREEN);
                    // A lone split never builds, whatever the package
                    // name: there is no base APK to clone.
                    if (editorBuildButton != null) {
                        editorBuildButton.setEnabled(!buildRunning && !isLoneSplit(st));
                    }
                } else {
                    packageStatus.setText("⚠ " + error);
                    packageStatus.setTextColor(Ui.RED_BRIGHT);
                    if (editorBuildButton != null) editorBuildButton.setEnabled(false);
                }
            }
        };
        packageInput.addTextChangedListener(simpleWatcher(validatePackage));
        regenerate.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                int guard = 0;
                String candidate;
                do {
                    st.attempt++;
                    candidate = PackageNames.suggestClone(info.packageName, st.attempt);
                } while (candidate != null && isInstalled(candidate) && guard++ < 50);
                packageInput.setText(candidate == null ? "" : candidate);
            }
        });

        // Permissions
        contentRoot.addView(Ui.sectionTitle(this, "Permissions to remove"));
        LinearLayout permsCard = Ui.card(this);
        List<String> permissions = info.permissions == null
                ? new ArrayList<String>() : new ArrayList<String>(info.permissions);
        Collections.sort(permissions);
        if (permissions.isEmpty()) {
            permsCard.addView(Ui.body(this, "This app requests no permissions."));
        } else {
            permsCard.addView(Ui.body(this,
                    "Checked permissions are stripped from the clone. Dangerous permissions "
                            + "are highlighted. Removing a permission an app truly needs can "
                            + "break its features, so remove with care."));
            for (final String permission : permissions) {
                boolean dangerous = st.dangerousPermissions.contains(permission);
                CheckBox cb = Ui.check(this,
                        permission + (dangerous ? "  (dangerous)" : ""),
                        st.removed.contains(permission), dangerous);
                cb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton b, boolean checked) {
                        if (checked) st.removed.add(permission);
                        else st.removed.remove(permission);
                    }
                });
                permsCard.addView(cb);
            }
        }
        contentRoot.addView(permsCard);

        // Hardening
        contentRoot.addView(Ui.sectionTitle(this, "Hardening"));
        LinearLayout hardenCard = Ui.card(this);
        hardenCard.addView(Ui.switchRow(this, "Harden the clone",
                "Apply conservative manifest hardening (for example, disabling cleartext "
                        + "traffic and backups where the original allows it).",
                st.harden, new Switch.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton b, boolean checked) {
                        st.harden = checked;
                        renderCompatibility(compatCard, st);
                    }
                }));
        hardenCard.addView(Ui.body(this,
                "Native libraries: the clone keeps the original extractNativeLibs setting so "
                        + "native code loads the same way as the original. If the original "
                        + "extracts its libraries, the clone does too."));
        contentRoot.addView(hardenCard);

        // Build
        contentRoot.addView(Ui.sectionTitle(this, "Build and install"));
        LinearLayout buildCard = Ui.card(this);
        editorProgress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        editorProgress.setMax(100);
        editorProgress.setProgress(0);
        editorProgress.setVisibility(View.GONE);
        buildCard.addView(editorProgress);
        editorStatus = Ui.body(this, isLoneSplit(st)
                ? "Building is disabled for a lone split APK. Clone the installed app "
                        + "(its whole split set is cloned together) or pick a full "
                        + ".apks bundle instead."
                : "The clone is rebuilt and signed locally with its own key, then Android "
                        + "asks you to confirm installation. Nothing leaves this device.");
        buildCard.addView(editorStatus);
        editorBuildButton = Ui.button(this, "Build and install clone", true);
        editorBuildButton.setEnabled(!buildRunning && !isLoneSplit(st));
        editorBuildButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                st.label = Ui.trim(labelInput.getText().toString(), 80);
                st.badge = Ui.trim(badgeInput.getText().toString(), 24);
                st.clonePackage = packageInput.getText().toString().trim();
                if (st.label.length() == 0) {
                    toast("Give the clone a name first.");
                    return;
                }
                startBuild(st);
            }
        });
        buildCard.addView(editorBuildButton);
        editorCancelButton = Ui.dangerButton(this, "Cancel build");
        editorCancelButton.setVisibility(buildRunning
                && buildingEditor == st ? View.VISIBLE : View.GONE);
        editorCancelButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (buildingEditor != st) return;
                buildCancel.set(true);
                setEditorStatus("Cancelling…", false);
            }
        });
        buildCard.addView(editorCancelButton);
        contentRoot.addView(buildCard);

        Button back = Ui.button(this, "Back", false);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                requestLeaveEditor(new Runnable() {
                    @Override public void run() { showSection("Apps"); }
                });
            }
        });
        contentRoot.addView(back);

        validatePackage.run();
        animateContentIn();
    }


    // ---------------------------------------------------------------- custom icon

    private void pickCustomIcon() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("image/*");
        try {
            startActivityForResult(intent, REQ_PICK_ICON);
        } catch (Exception e) {
            toast("No image picker is available on this device.");
        }
    }

    private void updateEditorIconPreview(EditorState st) {
        if (editorIconPreview == null || editorIconStatus == null) return;
        if (st.customIconBitmap != null) {
            editorIconPreview.setImageBitmap(st.customIconBitmap);
            editorIconStatus.setText("Custom icon selected. It replaces the "
                    + "clone's launcher icon; the original app is unchanged.");
        } else {
            AppItem original = findApp(st.info.packageName);
            if (original != null && original.icon != null) {
                editorIconPreview.setImageDrawable(original.icon);
            } else {
                editorIconPreview.setImageResource(
                        android.R.drawable.sym_def_app_icon);
            }
            editorIconStatus.setText(st.customIconMissing
                    ? "This clone had a custom icon, but its stored image "
                            + "is missing on this device. Pick an image "
                            + "again, or rebuild with the original icon."
                    : "Original icon. The clone keeps the app's own icon "
                            + "unless you choose a custom image.");
        }
        if (editorIconResetButton != null) {
            editorIconResetButton.setEnabled(st.customIconBitmap != null
                    || st.customIconMissing);
        }
    }

    /**
     * Decodes a picked image off the main thread: bounded read, EXIF
     * orientation applied, centre-cropped to a square and scaled to
     * 512x512. The canonical PNG is what gets stored privately and
     * handed to the core; the preview shows exactly that square.
     */
    private void handlePickedIcon(final Uri uri) {
        final EditorState st = editor;
        if (st == null || !editorOpen) return;
        final int pickSeq = iconPickSeq.incrementAndGet();
        submit(new Runnable() {
            @Override public void run() {
                try {
                    byte[] raw = readUriBytesCapped(uri,
                            MAX_ICON_SOURCE_BYTES);
                    int orientation = exifOrientation(raw);
                    BitmapFactory.Options bounds = new BitmapFactory.Options();
                    bounds.inJustDecodeBounds = true;
                    BitmapFactory.decodeByteArray(raw, 0, raw.length, bounds);
                    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) {
                        throw new IOException("That file is not a readable image.");
                    }
                    int sample = 1;
                    while (bounds.outWidth / (sample * 2) >= CUSTOM_ICON_SIZE
                            && bounds.outHeight / (sample * 2)
                                    >= CUSTOM_ICON_SIZE
                            && sample < 64) {
                        sample *= 2;
                    }
                    // A 20 MB file can still declare enormous dimensions
                    // (a tiny compressed panorama/bomb): the loop above
                    // stops when either side is small, so a 100000x512
                    // image would decode at full size and OOM. Bound the
                    // decoded pixel count regardless of aspect ratio.
                    while (sample < 1024
                            && (long) (bounds.outWidth / sample)
                                    * (bounds.outHeight / sample)
                                    > 4L * 1024L * 1024L) {
                        sample *= 2;
                    }
                    BitmapFactory.Options opts = new BitmapFactory.Options();
                    opts.inSampleSize = sample;
                    Bitmap decoded = BitmapFactory.decodeByteArray(
                            raw, 0, raw.length, opts);
                    if (decoded == null) {
                        throw new IOException("That file is not a readable image.");
                    }
                    Bitmap oriented = applyExifOrientation(decoded, orientation);
                    Bitmap square = centreCropSquare(oriented,
                            CUSTOM_ICON_SIZE);
                    final byte[] png = encodeBitmap(square,
                            Bitmap.CompressFormat.PNG, 100);
                    if (png == null || png.length == 0) {
                        throw new IOException("The image could not be prepared.");
                    }
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (editor != st || !editorOpen
                                    || pickSeq != iconPickSeq.get()) return;
                            st.customIconPng = png;
                            st.customIconBitmap = square;
                            st.customIconMissing = false;
                            updateEditorIconPreview(st);
                            toast("Custom icon selected.");
                        }
                    });
                } catch (final Exception e) {
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (editor != st || !editorOpen
                                    || pickSeq != iconPickSeq.get()) return;
                            toast("Could not use that image: "
                                    + safeMessage(e));
                        }
                    });
                }
            }
        });
    }

    private byte[] readUriBytesCapped(Uri uri, long cap) throws IOException {
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) throw new IOException("Could not open the image.");
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            long total = 0;
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > cap) {
                    throw new IOException("Image is larger than 20 MB.");
                }
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static int exifOrientation(byte[] raw) {
        try {
            ExifInterface exif = new ExifInterface(
                    new java.io.ByteArrayInputStream(raw));
            return exif.getAttributeInt(ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL);
        } catch (Exception e) {
            return ExifInterface.ORIENTATION_NORMAL;
        }
    }

    private static Bitmap applyExifOrientation(Bitmap bitmap, int orientation) {
        Matrix matrix = new Matrix();
        switch (orientation) {
            case ExifInterface.ORIENTATION_ROTATE_90:
                matrix.postRotate(90f); break;
            case ExifInterface.ORIENTATION_ROTATE_180:
                matrix.postRotate(180f); break;
            case ExifInterface.ORIENTATION_ROTATE_270:
                matrix.postRotate(270f); break;
            case ExifInterface.ORIENTATION_FLIP_HORIZONTAL:
                matrix.postScale(-1f, 1f); break;
            case ExifInterface.ORIENTATION_FLIP_VERTICAL:
                matrix.postScale(1f, -1f); break;
            case ExifInterface.ORIENTATION_TRANSPOSE:
                matrix.postRotate(90f); matrix.postScale(-1f, 1f); break;
            case ExifInterface.ORIENTATION_TRANSVERSE:
                matrix.postRotate(270f); matrix.postScale(-1f, 1f); break;
            default:
                return bitmap;
        }
        try {
            return Bitmap.createBitmap(bitmap, 0, 0, bitmap.getWidth(),
                    bitmap.getHeight(), matrix, true);
        } catch (Exception e) {
            return bitmap;
        }
    }

    private static Bitmap centreCropSquare(Bitmap bitmap, int size) {
        int side = Math.min(bitmap.getWidth(), bitmap.getHeight());
        int x = (bitmap.getWidth() - side) / 2;
        int y = (bitmap.getHeight() - side) / 2;
        Bitmap cropped = Bitmap.createBitmap(bitmap, x, y, side, side);
        if (side == size) return cropped;
        return Bitmap.createScaledBitmap(cropped, size, size, true);
    }

    /**
     * Adaptive-icon foreground variant: the image occupies the central
     * 72/108 of the layer, so launcher masks show the whole square
     * instead of cropping its edges. Transparent around it; the app's
     * adaptive background (kept or replaced full-bleed) shows through.
     */
    private static Bitmap paddedIconBitmap(Bitmap square) {
        int size = square.getWidth();
        int inner = Math.max(1, size * 72 / 108);
        Bitmap out = Bitmap.createBitmap(size, size,
                Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(out);
        Bitmap scaled = Bitmap.createScaledBitmap(square, inner, inner, true);
        canvas.drawBitmap(scaled, (size - inner) / 2f, (size - inner) / 2f,
                null);
        return out;
    }

    /** JPEG has no transparency: flatten onto glossy black. */
    private static Bitmap flattenedIconBitmap(Bitmap square) {
        Bitmap out = Bitmap.createBitmap(square.getWidth(),
                square.getHeight(), Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(out);
        canvas.drawColor(Ui.BLACK);
        canvas.drawBitmap(square, 0f, 0f, null);
        return out;
    }

    private static Bitmap.CompressFormat webpFormat() {
        return Build.VERSION.SDK_INT >= 30
                ? Bitmap.CompressFormat.WEBP_LOSSLESS
                : Bitmap.CompressFormat.WEBP;
    }

    private static byte[] encodeBitmap(Bitmap bitmap,
                                       Bitmap.CompressFormat format,
                                       int quality) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (!bitmap.compress(format, quality, out)) {
            throw new IOException("Image encoding failed.");
        }
        return out.toByteArray();
    }

    private File cloneIconFile(String clonePackage) {
        // Clone package names are validated [a-zA-Z0-9_.], safe as a
        // file name inside private app storage.
        return new File(new File(getFilesDir(), "clone-icons"),
                clonePackage + ".png");
    }

    private byte[] readStoredCloneIcon(String clonePackage) {
        File file = cloneIconFile(clonePackage);
        if (!file.isFile() || file.length() == 0
                || file.length() > 4L * 1024L * 1024L) {
            return null;
        }
        try {
            InputStream in = new BufferedInputStream(
                    new FileInputStream(file));
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                long total = 0;
                while ((n = in.read(buf)) != -1) {
                    total += n;
                    if (total > 4L * 1024L * 1024L) return null;
                    out.write(buf, 0, n);
                }
                return out.toByteArray();
            } finally {
                in.close();
            }
        } catch (Exception e) {
            return null;
        }
    }

    private File clonePendingIconFile(String clonePackage) {
        return new File(new File(getFilesDir(), "clone-icons"),
                clonePackage + ".pending.png");
    }

    private void writePendingCloneIcon(String clonePackage, byte[] png)
            throws IOException {
        File file = clonePendingIconFile(clonePackage);
        File dir = file.getParentFile();
        if (dir != null && !dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Could not store the custom icon.");
        }
        File tmp = new File(dir, clonePackage + ".pending.png.tmp");
        try {
            FileOutputStream out = new FileOutputStream(tmp);
            try {
                out.write(png);
                out.flush();
                out.getFD().sync();
            } finally {
                out.close();
            }
        } catch (IOException e) {
            tmp.delete();
            throw e;
        }
        if (!tmp.renameTo(file)) {
            tmp.delete();
            throw new IOException("Could not store the custom icon.");
        }
    }

    private void deletePendingCloneIcon(String clonePackage) {
        try {
            clonePendingIconFile(clonePackage).delete();
        } catch (Exception ignored) {
            // Best effort: a leftover pending image is overwritten or
            // removed on the next build/install result for this clone.
        }
    }

    private void deleteStoredCloneIcon(String clonePackage) {
        try {
            cloneIconFile(clonePackage).delete();
            clonePendingIconFile(clonePackage).delete();
        } catch (Exception ignored) {
            // Best effort: a leftover private image is harmless and is
            // overwritten or removed on the next build for this clone.
        }
    }

    private void renderCompatibility(LinearLayout card, EditorState st) {
        card.removeAllViews();
        int score = 0;
        List<String> warnings = null;
        try {
            // splitInstalled means the full split set is available and
            // will be cloned together; Compatibility separately scores
            // info.splitNames (this single file declares itself a split,
            // a lone split that cannot build). Passing splitNames here
            // as well double-warned and double-penalised split files.
            score = Compatibility.score(st.info, st.splitInstalled);
            warnings = Compatibility.assess(st.info, st.splitInstalled);
        } catch (Exception ignored) {
            // Compatibility is advisory; never block the editor on it.
        }
        if (score < 0) score = 0;
        if (score > 100) score = 100;
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView scoreView = Ui.text(this, Ui.num(score), 34f,
                score >= 75 ? Ui.GREEN : (score >= 45 ? Ui.GOLD_BRIGHT : Ui.RED_BRIGHT), true);
        row.addView(scoreView);
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(Ui.dp(this, 12), 0, 0, 0);
        texts.addView(Ui.text(this, "Compatibility score / 100", 15f, Ui.TEXT, true));
        texts.addView(Ui.body(this, score >= 75
                ? "This app looks like a good cloning candidate."
                : score >= 45
                ? "Cloning may work, but read the warnings below."
                : "Cloning is risky for this app; consider the sandbox."));
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(row);
        ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        bar.setProgress(score);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, Ui.dp(this, 10), 0, Ui.dp(this, 10));
        card.addView(bar, lp);
        if (warnings != null) {
            for (String warning : warnings) {
                TextView t = Ui.text(this, "⚠ " + warning, 14f, Ui.MUTED, false);
                t.setPadding(0, Ui.dp(this, 3), 0, Ui.dp(this, 3));
                card.addView(t);
            }
        }
    }

    private TextWatcher simpleWatcher(final Runnable action) {
        return new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void afterTextChanged(Editable s) { action.run(); }
        };
    }

    private static String joinList(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static String safeMessage(Exception e) {
        String m = e.getMessage();
        return m == null || m.length() == 0 ? e.getClass().getSimpleName() : m;
    }

    private void setEditorStatus(final String message, final boolean error) {
        runUi(new Runnable() {
            @Override public void run() {
                if (editorStatus != null) {
                    editorStatus.setText(message);
                    editorStatus.setTextColor(error ? Ui.RED_BRIGHT : Ui.MUTED);
                }
            }
        });
    }

    /** Status update from a build thread: only its own editor. */
    private void setBuildStatus(final EditorState buildEditor,
                                final String message, final boolean error) {
        runUi(new Runnable() {
            @Override public void run() {
                if (editor == buildEditor && editorOpen) {
                    setEditorStatus(message, error);
                }
            }
        });
    }

    /** Clears the busy guard only if this build is still the current
     *  one; a cancelled build finishing late must not clear the next
     *  build's guard. Returns true when it was current. */
    private boolean finishBuild(AtomicBoolean jobCancel,
                                EditorState buildEditor) {
        if (buildCancel != jobCancel) return false;
        buildRunning = false;
        if (buildingEditor == buildEditor) buildingEditor = null;
        return true;
    }

    private void startBuild(EditorState editorState) {
        if (buildRunning) {
            toast("A clone build is already in progress.");
            return;
        }
        final EditorState st = editorState.copyForBuild();
        if (isLoneSplit(st)) {
            toast("A lone split APK cannot be cloned. Clone the installed "
                    + "app or pick a full .apks bundle instead.");
            return;
        }
        String error = PackageNames.validateClone(st.info.packageName, st.clonePackage);
        if (error != null) {
            toast(error);
            return;
        }
        // The pending install record and staged icon are keyed by clone
        // package, so a second build of the same package while an
        // earlier install is still unresolved would overwrite them:
        // the first result could then register this build's label and
        // options, promote/delete its icon, or (on failure) delete this
        // build's record. Reject until the earlier install resolves;
        // its receiver clears the pending record on success, failure,
        // and cancellation, after which building again works. The one
        // exception is an orphaned record whose result can no longer
        // arrive (restart/process death during confirmation): that
        // path promotes a provably landed install or offers a
        // user-confirmed clear, never a silent overwrite.
        if (hasPendingClone(st.clonePackage)) {
            handlePendingCloneCollision(editorState, st);
            return;
        }
        // The build writes unsigned/signed clones into the cache:
        // register before starting so a queued cache clear cannot
        // delete them mid-build (F3). Released in the build's finally
        // (or below if the build never starts).
        if (!beginCacheUse()) {
            toast("Wait for the cache to finish clearing, then build "
                    + "again.");
            return;
        }
        // Fresh token per build: never reset a shared flag, or a
        // cancelled build still finishing would see "not cancelled"
        // again and resurrect (install its clone, touch this editor).
        final AtomicBoolean jobCancel = new AtomicBoolean(false);
        final EditorState buildEditor = editorState;
        buildCancel = jobCancel;
        buildingEditor = buildEditor;
        buildRunning = true;
        if (editorBuildButton != null) editorBuildButton.setEnabled(false);
        if (editorCancelButton != null) editorCancelButton.setVisibility(View.VISIBLE);
        if (editorProgress != null) {
            editorProgress.setVisibility(View.VISIBLE);
            editorProgress.setProgress(0);
        }
        setEditorStatus("Preparing clone…", false);

        boolean submitted = submit(new Runnable() {
            @Override public void run() {
                // Unique per build: a cancelled build finishing late must
                // not delete the next build's files (shared fixed names
                // allowed exactly that race). A split set gets its own
                // directory so the whole set cleans up recursively.
                String suffix = "-" + System.nanoTime() + ".apk";
                File unsigned = new File(getCacheDir(), "clone-unsigned" + suffix);
                File signed = new File(getCacheDir(), "clone-signed" + suffix);
                File setDir = null;
                // Whether this build wrote the pending record/icon, and
                // whether its install session was committed. A failure
                // after writing pending state but before commit (for
                // example cancelling while writing the session) gets no
                // install result, so this build must clear its own
                // pending state or it would block the package forever.
                final AtomicBoolean pendingOwned = new AtomicBoolean(false);
                final AtomicBoolean installCommitted = new AtomicBoolean(false);
                try {
                    // Unsigned + signed copies live in the cache at once;
                    // fail clearly up front instead of mid-transform
                    // when storage cannot hold both.
                    long sourceBytes = 0;
                    if (st.splitFiles != null && st.splitFiles.size() > 1) {
                        for (File part : st.splitFiles) {
                            if (part != null) sourceBytes += part.length();
                        }
                    } else if (st.sourceFile != null) {
                        sourceBytes = st.sourceFile.length();
                    }
                    if (sourceBytes > 0 && getCacheDir().getUsableSpace()
                            < sourceBytes * 2L + 16L * 1024L * 1024L) {
                        throw new IOException("Not enough free storage to "
                                + "build this clone. Free some space and "
                                + "try again.");
                    }
                    CloneOptions options = new CloneOptions();
                    options.originalPackage = st.info.packageName;
                    options.clonePackage = st.clonePackage;
                    options.label = st.badge.length() == 0
                            ? st.label : st.label + " " + st.badge;
                    options.badgeText = st.badge;
                    if (st.customIconPng != null
                            && st.customIconBitmap != null) {
                        // Variants the core may need, generated from the
                        // canonical square image: full-bleed for legacy
                        // raster icons, safe-zone padded for adaptive
                        // foreground/monochrome layers, in each format
                        // an original icon file may use.
                        options.customIconPng = st.customIconPng;
                        Bitmap padded = paddedIconBitmap(st.customIconBitmap);
                        options.customIconPngPadded = encodeBitmap(padded,
                                Bitmap.CompressFormat.PNG, 100);
                        options.customIconWebp = encodeBitmap(
                                st.customIconBitmap, webpFormat(), 95);
                        options.customIconWebpPadded = encodeBitmap(padded,
                                webpFormat(), 95);
                        options.customIconJpeg = encodeBitmap(
                                flattenedIconBitmap(st.customIconBitmap),
                                Bitmap.CompressFormat.JPEG, 92);
                    }
                    options.removePermissions = new HashSet<String>(st.removed);
                    options.harden = st.harden;

                    ProgressListener progress = new ProgressListener() {
                        @Override public void onProgress(final int percent,
                                                         final String message) {
                            if (jobCancel.get()) {
                                throw new RuntimeException("Cancelled by user.");
                            }
                            runUi(new Runnable() {
                                @Override public void run() {
                                    if (editor != buildEditor || !editorOpen) return;
                                    if (editorProgress != null) {
                                        editorProgress.setProgress(
                                                Math.max(0, Math.min(90, percent * 9 / 10)));
                                    }
                                    if (message != null && message.length() > 0) {
                                        setEditorStatus(message, false);
                                    }
                                }
                            });
                        }
                    };

                    boolean splitSet = st.splitFiles != null
                            && st.splitFiles.size() > 1;
                    List<File> unsignedSet = null;
                    if (splitSet) {
                        setDir = new File(getCacheDir(),
                                "clone-set-" + System.nanoTime());
                        if (!setDir.mkdirs()) {
                            throw new IOException(
                                    "Could not prepare cache space for the split set.");
                        }
                        // Base first; the clone label is applied to the
                        // base only, every split keeps its split name.
                        unsignedSet = ApkTransformer.transformSet(
                                st.splitFiles, setDir, options, progress);
                        if (unsignedSet == null
                                || unsignedSet.size() != st.splitFiles.size()) {
                            throw new IOException("The rebuilt split set is incomplete.");
                        }
                        for (File part : unsignedSet) {
                            if (part == null || !part.isFile() || part.length() == 0) {
                                throw new IOException("A rebuilt split APK is empty.");
                            }
                        }
                    } else {
                        ApkTransformer.transform(st.sourceFile, unsigned, options,
                                progress);
                        if (!unsigned.isFile() || unsigned.length() == 0) {
                            throw new IOException("The rebuilt APK is empty.");
                        }
                    }
                    if (jobCancel.get()) throw new IOException("Cancelled by user.");

                    setBuildStatus(buildEditor,
                            "Signing with the clone's own key…", false);
                    CloneKeyManager.KeyMaterial keys = keyManager.getOrCreate(st.clonePackage);
                    // sign() verifies the signed APK once, including
                    // the clone package identity (N2). Every part of a
                    // split set is signed with the same clone key, as
                    // Android requires one signer for the whole set.
                    List<File> signedSet = null;
                    if (splitSet) {
                        signedSet = new ArrayList<File>();
                        for (int i = 0; i < unsignedSet.size(); i++) {
                            if (jobCancel.get()) {
                                throw new IOException("Cancelled by user.");
                            }
                            File signedPart = new File(setDir,
                                    i == 0 ? "signed-base.apk"
                                            : "signed-split-" + i + ".apk");
                            ApkSignerV2.sign(unsignedSet.get(i), signedPart,
                                    keys.privateKey, keys.certificate,
                                    st.clonePackage);
                            if (!signedPart.isFile() || signedPart.length() == 0) {
                                throw new IOException(
                                        "Signing produced an empty split APK.");
                            }
                            signedSet.add(signedPart);
                            final int signingPercent = 90
                                    + (i + 1) * 5 / unsignedSet.size();
                            runUi(new Runnable() {
                                @Override public void run() {
                                    if (editor == buildEditor && editorOpen
                                            && editorProgress != null) {
                                        editorProgress.setProgress(signingPercent);
                                    }
                                }
                            });
                        }
                    } else {
                        ApkSignerV2.sign(unsigned, signed, keys.privateKey,
                                keys.certificate, st.clonePackage);
                        if (!signed.isFile() || signed.length() == 0) {
                            throw new IOException("Signing produced an empty APK.");
                        }
                    }
                    if (jobCancel.get()) throw new IOException("Cancelled by user.");

                    runUi(new Runnable() {
                        @Override public void run() {
                            if (editor != buildEditor || !editorOpen) return;
                            if (editorProgress != null) editorProgress.setProgress(95);
                            setEditorStatus("Waiting for Android install confirmation…", false);
                        }
                    });
                    savePendingClone(st, pendingOwned);
                    // Record exactly which editor/package/submitted
                    // state this session belongs to before committing,
                    // so its result can be correlated (see receiver).
                    awaitingInstallEditor = buildEditor;
                    awaitingInstallPackage = st.clonePackage;
                    awaitingInstallFingerprint = st.fingerprint();
                    awaitingInstallSessionId = 0;
                    if (splitSet) {
                        installApks(signedSet, st.clonePackage, st.label,
                                jobCancel, buildEditor, installCommitted);
                    } else {
                        List<File> single = new ArrayList<File>();
                        single.add(signed);
                        installApks(single, st.clonePackage, st.label,
                                jobCancel, buildEditor, installCommitted);
                    }
                    // Session committed: Android has its own copy now.
                    finishBuild(jobCancel, buildEditor);
                } catch (final Exception e) {
                    final boolean wasCurrent =
                            finishBuild(jobCancel, buildEditor);
                    if (pendingOwned.get() && !installCommitted.get()) {
                        // No session was committed, so no install result
                        // is coming: clear only this build's pending
                        // record/icon (never another session's, which
                        // the savePendingClone guard keeps us from
                        // having overwritten). Once committed, the
                        // receiver owns clearing on every result.
                        clearPendingClone(st.clonePackage);
                    }
                    if (awaitingInstallEditor == buildEditor
                            && st.clonePackage.equals(awaitingInstallPackage)) {
                        // Commit never happened (or failed): no install
                        // result is coming for this editor.
                        awaitingInstallEditor = null;
                        awaitingInstallPackage = null;
                        awaitingInstallFingerprint = null;
                        awaitingInstallSessionId = 0;
                    }
                    runUi(new Runnable() {
                        @Override public void run() {
                            String message = jobCancel.get()
                                    ? "Build cancelled. No clone was installed."
                                    : "Build failed: " + safeMessage(e);
                            // A stale (cancelled/superseded) build must
                            // not re-enable buttons, hide the cancel
                            // button/progress, or rewrite the status of
                            // the editor/build that replaced it.
                            if (wasCurrent && editor == buildEditor
                                    && editorOpen) {
                                resetEditorBuildControls(st);
                                setEditorStatus(message, !jobCancel.get());
                            }
                            toast(message);
                        }
                    });
                } finally {
                    // Never leave a full unsigned + signed clone (or a
                    // whole split set) in the cache after success,
                    // failure or cancellation.
                    unsigned.delete();
                    signed.delete();
                    if (setDir != null) deleteRecursive(setDir);
                    endCacheUse();
                }
            }
        });
        if (!submitted) {
            finishBuild(jobCancel, buildEditor);
            endCacheUse();
            resetEditorBuildControls(st);
            setEditorStatus("Build could not start. Try again.", true);
            toast("Build could not start. Try again.");
        }
    }

    private boolean hasPendingClone(String clonePackage) {
        return getSharedPreferences(InstallStatusReceiver.PREFS, MODE_PRIVATE)
                .contains(InstallStatusReceiver.pendingKey(clonePackage));
    }

    private static String pendingCloneMessage(String clonePackage) {
        return "An earlier install of " + clonePackage + " has not "
                + "finished yet. Finish or cancel that install in the "
                + "system installer, then build again. Building the same "
                + "clone package now would overwrite the earlier "
                + "install's record.";
    }

    /**
     * A pending record for this clone package already exists. A live
     * install in this process (or a young record whose session may
     * still resolve) keeps the hard rejection: overwriting it would
     * corrupt that install's result. An orphaned record — restart or
     * process death during confirmation, so no result can arrive —
     * is recovered instead of blocking the package forever: a
     * provably landed install is registered, and clearing the record
     * is offered only with explicit user confirmation.
     */
    private void handlePendingCloneCollision(
            final EditorState editorState, EditorState st) {
        final String clonePackage = st.clonePackage;
        final JSONObject pending = InstallStatusReceiver.readPendingJson(
                this, clonePackage);
        final long pendingSince = pending == null ? 0L
                : pending.optLong("pendingSince", 0L);
        final int pendingSessionId = pending == null ? 0
                : pending.optInt("pendingSessionId", 0);
        final int sessionState = pendingSessionState(clonePackage,
                pendingSessionId);
        int decision = pendingRecoveryDecision(clonePackage, pending,
                sessionState);
        if (decision == PendingInstallRecovery.PROMOTE_INSTALLED) {
            setEditorStatus("This clone is already installed. "
                    + "Restoring its record…", false);
            submit(new Runnable() {
                @Override public void run() {
                    final boolean restored = promotePendingCloneNow(
                            clonePackage, pendingSessionId);
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (restored) {
                                setEditorStatus("Clone record restored. "
                                        + "Tap Build again only if you "
                                        + "want to rebuild it.", false);
                                infoDialog("Clone already installed",
                                        "The earlier install of "
                                        + clonePackage + " did complete, "
                                        + "so its clone record has been "
                                        + "restored. Tap Build again "
                                        + "only if you want to rebuild "
                                        + "the clone.");
                                loadAppsAsync(true);
                            } else {
                                String message = "The earlier install "
                                        + "of " + clonePackage
                                        + " completed, but its record "
                                        + "could not be restored yet. "
                                        + "Try again in a moment.";
                                setEditorStatus(message, true);
                                infoDialog("Install already in progress",
                                        message);
                            }
                        }
                    });
                }
            });
            return;
        }
        if (decision != PendingInstallRecovery.OFFER_CLEAR_ORPHAN) {
            String message = pendingCloneMessage(clonePackage);
            if (decision == PendingInstallRecovery.BLOCK_WAIT
                    && pendingSince > 0) {
                long remainingMs = PendingInstallRecovery.STALE_MS
                        - (System.currentTimeMillis() - pendingSince);
                long minutes = Math.max(1L,
                        (remainingMs + 59999L) / 60000L);
                message += " If the system prompt is gone (for example "
                        + "after a restart), tap Build again in about "
                        + minutes + (minutes == 1 ? " minute" : " minutes")
                        + " and CloneForge will offer to clear the "
                        + "unfinished record.";
            }
            setEditorStatus(message, true);
            infoDialog("Install already in progress", message);
            return;
        }
        String reason;
        if (sessionState == PendingInstallRecovery.SESSION_GONE) {
            reason = "Android no longer knows the earlier install "
                    + "session for " + clonePackage + ", so its result "
                    + "will never arrive. This usually means the device "
                    + "restarted or the install was dropped while "
                    + "confirmation was waiting.";
        } else if (sessionState
                == PendingInstallRecovery.SESSION_NOT_COMMITTED) {
            reason = "The earlier build of " + clonePackage
                    + " stopped before its install was handed to "
                    + "Android, so no install result will arrive.";
        } else if (pendingSince <= 0) {
            reason = "An unfinished install record for " + clonePackage
                    + " was left behind and CloneForge cannot tell how "
                    + "old it is.";
        } else {
            reason = "The earlier install of " + clonePackage
                    + " has been unfinished for over 30 minutes and is "
                    + "not running in CloneForge now.";
        }
        String message = reason + "\n\nOnly clear it if no system "
                + "install prompt for this clone is waiting. Clearing "
                + "removes the unfinished record and its staged icon "
                + "so you can build again; it does not uninstall "
                + "anything. If that install later completes anyway, "
                + "build the clone again to register it.";
        setEditorStatus("Unfinished install record for " + clonePackage
                + ".", true);
        dialog("Unfinished install record", message)
                .setPositiveButton("Clear and build",
                        new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        clearOrphanPendingAndBuild(editorState,
                                clonePackage, pendingSince,
                                pendingSessionId);
                    }
                })
                .setNegativeButton("Keep waiting", null)
                .show();
    }

    /**
     * Clears exactly the orphaned record the user confirmed — never a
     * record that changed, or became live in this process, while the
     * confirmation dialog was open — then starts the build again.
     */
    private void clearOrphanPendingAndBuild(EditorState editorState,
                                            String clonePackage,
                                            long pendingSince,
                                            int pendingSessionId) {
      // Identity check and clear are one atomic step against the
      // receiver and a concurrent build's pending save.
      synchronized (InstallStatusReceiver.PENDING_LOCK) {
        if (InstallStatusReceiver.isLivePending(clonePackage)) {
            toast(pendingCloneMessage(clonePackage));
            return;
        }
        JSONObject current = InstallStatusReceiver.readPendingJson(
                this, clonePackage);
        long currentSince = current == null ? 0L
                : current.optLong("pendingSince", 0L);
        int currentSessionId = current == null ? 0
                : current.optInt("pendingSessionId", 0);
        if (currentSince != pendingSince
                || currentSessionId != pendingSessionId) {
            toast("The unfinished install record changed, so it was "
                    + "not cleared. Tap Build again to review it.");
            return;
        }
        if (pendingSessionId > 0) {
            // Best effort: stop a stale session from installing later
            // over the new build. Its abort result, if any arrives,
            // is session-correlated and cannot delete the new
            // build's pending record.
            try {
                getPackageManager().getPackageInstaller()
                        .abandonSession(pendingSessionId);
            } catch (Exception ignored) {
                // The session may already be gone; clearing proceeds.
            }
        }
        clearPendingClone(clonePackage);
        startBuild(editorState);
      }
    }

    /** Android session evidence for a pending record. */
    private int pendingSessionState(String clonePackage,
                                    int pendingSessionId) {
        if (pendingSessionId < 0) {
            return PendingInstallRecovery.SESSION_NOT_COMMITTED;
        }
        if (pendingSessionId == 0) {
            return PendingInstallRecovery.SESSION_UNKNOWN;
        }
        try {
            PackageInstaller.SessionInfo info = getPackageManager()
                    .getPackageInstaller()
                    .getSessionInfo(pendingSessionId);
            if (info == null) {
                return PendingInstallRecovery.SESSION_GONE;
            }
            String sessionPackage = info.getAppPackageName();
            if (sessionPackage != null
                    && !sessionPackage.equals(clonePackage)) {
                // The id was reused by an unrelated session; ours is
                // gone.
                return PendingInstallRecovery.SESSION_GONE;
            }
            return PendingInstallRecovery.SESSION_EXISTS;
        } catch (Exception e) {
            // Fail closed: unknown evidence waits or goes stale, it
            // never proves an orphan.
            return PendingInstallRecovery.SESSION_UNKNOWN;
        }
    }

    /** Recovery decision for one pending record; see the core class. */
    private int pendingRecoveryDecision(String clonePackage,
                                        JSONObject pending,
                                        int sessionState) {
        boolean installed = false;
        long installedVersionCode = -1L;
        long installedLastUpdate = 0L;
        try {
            PackageInfo info = getPackageManager()
                    .getPackageInfo(clonePackage, 0);
            installed = true;
            installedVersionCode = Build.VERSION.SDK_INT >= 28
                    ? info.getLongVersionCode() : info.versionCode;
            installedLastUpdate = info.lastUpdateTime;
        } catch (Exception notInstalled) {
            installed = false;
        }
        return PendingInstallRecovery.decide(
                InstallStatusReceiver.isLivePending(clonePackage),
                pending == null ? 0L
                        : pending.optLong("pendingSince", 0L),
                System.currentTimeMillis(),
                sessionState,
                installed,
                installedVersionCode,
                pending == null ? -1L
                        : pending.optLong("versionCode", -1L),
                installedLastUpdate);
    }

    /**
     * Registers a pending clone whose install provably landed but
     * whose result never arrived. Background thread only (registry
     * and icon file I/O). Returns true when the pending record is
     * gone afterwards.
     */
    private boolean promotePendingCloneNow(String clonePackage,
                                           int pendingSessionId) {
      // Finalize + leftover-icon cleanup atomic against a new
      // build saving its pending record/icon for the same package.
      synchronized (InstallStatusReceiver.PENDING_LOCK) {
        InstallStatusReceiver.finalizePendingClone(this, clonePackage,
                pendingSessionId > 0 ? pendingSessionId : -1);
        boolean gone = InstallStatusReceiver.readPendingJson(
                this, clonePackage) == null
                && !hasPendingClone(clonePackage);
        if (gone) {
            // A promoted clone's staged icon was already applied; this
            // only removes a leftover from a definitively unusable
            // record that finalize dropped.
            deletePendingCloneIcon(clonePackage);
            InstallStatusReceiver.clearLivePending(clonePackage);
            registry.load();
        }
        return gone;
      }
    }

    /**
     * Startup reconciliation: a pending install that provably landed
     * while CloneForge was away (restart during confirmation) is
     * registered without waiting for a build attempt. Orphaned
     * records are never cleared silently here; clearing is offered,
     * with user confirmation, when the user next builds that clone.
     */
    private void reconcilePendingInstallsAsync() {
        submit(new Runnable() {
            @Override public void run() {
                for (String clonePackage : InstallStatusReceiver
                        .pendingPackages(MainActivity.this)) {
                    if (destroyed) return;
                    if (InstallStatusReceiver
                            .isLivePending(clonePackage)) {
                        continue;
                    }
                    JSONObject pending = InstallStatusReceiver
                            .readPendingJson(MainActivity.this,
                                    clonePackage);
                    if (pending == null) continue;
                    int sessionState = pendingSessionState(clonePackage,
                            pending.optInt("pendingSessionId", 0));
                    int decision = pendingRecoveryDecision(clonePackage,
                            pending, sessionState);
                    if (decision != PendingInstallRecovery
                            .PROMOTE_INSTALLED) {
                        continue;
                    }
                    if (promotePendingCloneNow(clonePackage,
                            pending.optInt("pendingSessionId", 0))) {
                        final String restored = clonePackage;
                        runUi(new Runnable() {
                            @Override public void run() {
                                toast("Recovered the installed clone "
                                        + "record for " + restored + ".");
                                if ("Clones".equals(section)
                                        && !editorOpen && !detailOpen) {
                                    showSection("Clones");
                                }
                                loadAppsAsync(true);
                            }
                        });
                    }
                }
            }
        });
    }

    /**
     * Records which PackageInstaller session owns the pending record,
     * before that session commits. Best effort: if this fails the
     * record keeps the not-committed sentinel and recovery falls back
     * to the stale/user-confirmed path, so the install itself must
     * not fail over bookkeeping.
     */
    private void recordPendingSession(String clonePackage, int sessionId) {
      synchronized (InstallStatusReceiver.PENDING_LOCK) {
        try {
            JSONObject pending = InstallStatusReceiver.readPendingJson(
                    this, clonePackage);
            if (pending == null) return;
            pending.put("pendingSessionId", sessionId);
            getSharedPreferences(InstallStatusReceiver.PREFS, MODE_PRIVATE)
                    .edit()
                    .putString(InstallStatusReceiver
                            .pendingKey(clonePackage), pending.toString())
                    .commit();
        } catch (Exception ignored) {
            // See above: never fail the install over bookkeeping.
        }
      }
    }

    /** Clears a pending record/icon this build itself wrote and never
     *  committed, or an orphaned record the user explicitly confirmed
     *  clearing. Must never be used for another session's record. */
    private void clearPendingClone(String clonePackage) {
      synchronized (InstallStatusReceiver.PENDING_LOCK) {
        InstallStatusReceiver.clearLivePending(clonePackage);
        try {
            getSharedPreferences(InstallStatusReceiver.PREFS, MODE_PRIVATE)
                    .edit()
                    .remove(InstallStatusReceiver.pendingKey(clonePackage))
                    .commit();
        } catch (Exception ignored) {
            // Best effort; the staged icon is still removed below.
        }
        deletePendingCloneIcon(clonePackage);
      }
    }

    private void savePendingClone(EditorState st,
                                  AtomicBoolean pendingOwned) throws Exception {
      // Check + staged icon + record commit are atomic against the
      // install receiver: a stale result landing in between could
      // delete the staged icon and clear this build's live mark.
      synchronized (InstallStatusReceiver.PENDING_LOCK) {
        // Re-check at the overwrite point, not only in startBuild: the
        // staged icon and pending record below are keyed by clone
        // package, so writing them over an unresolved earlier install
        // of the same package would corrupt that session's result.
        if (hasPendingClone(st.clonePackage)) {
            throw new IOException(pendingCloneMessage(st.clonePackage));
        }
        pendingOwned.set(true);
        // Live in this process from here until its install result (or
        // a pre-commit failure cleanup) resolves it: orphan recovery
        // must never offer to clear this record.
        InstallStatusReceiver.markLivePending(st.clonePackage);
        JSONObject o = new JSONObject();
        o.put("originalPackage", st.info.packageName);
        o.put("clonePackage", st.clonePackage);
        o.put("label", st.badge.length() == 0 ? st.label : st.label + " " + st.badge);
        o.put("versionName", st.info.versionName == null ? "" : st.info.versionName);
        o.put("versionCode", st.info.versionCode);
        o.put("createdAt", st.prefill != null ? st.prefill.createdAt
                : System.currentTimeMillis());
        JSONArray removed = new JSONArray();
        for (String p : st.removed) removed.put(p);
        o.put("removedPermissions", removed);
        o.put("harden", st.harden);
        // Orphan-recovery bookkeeping: when this record was written,
        // and which install session owns it. The session id starts as
        // the not-committed sentinel and is replaced with the real id
        // before commit (see recordPendingSession), so a record left
        // by a restart can be told apart from a live install and a
        // stale result can be told apart from this build's result.
        o.put("pendingSince", System.currentTimeMillis());
        o.put("pendingSessionId", -1);
        o.put("customIcon", st.customIconPng != null);
        // Private image storage, staged as pending: the stored icon is
        // only replaced (or removed, on reset) by the install receiver
        // after the install actually succeeds. Writing/deleting it here
        // meant a cancelled/failed install silently changed or lost the
        // existing clone's icon while its registry flag stayed set.
        if (st.customIconPng != null) {
            writePendingCloneIcon(st.clonePackage, st.customIconPng);
        } else {
            deletePendingCloneIcon(st.clonePackage);
        }
        // The registry records only "installed" or "file"; a picked
        // .apks bundle came from a file, so record it as one.
        o.put("source", "bundle".equals(st.sourceKind) ? "file" : st.sourceKind);
        // commit(): the pending record must be durable before the install
        // session commits, even if the process is killed during install.
        // Per-clone-package pending record: a single shared slot was
        // overwritten when a second build started while the first
        // install confirmation was still unresolved, losing/mismatching
        // the first clone's registry record.
        boolean saved = getSharedPreferences(InstallStatusReceiver.PREFS, MODE_PRIVATE)
                .edit()
                .putString(InstallStatusReceiver.pendingKey(st.clonePackage),
                        o.toString())
                .remove(InstallStatusReceiver.KEY_PENDING)
                .commit();
        if (!saved) throw new IOException("Could not save the pending clone record.");
      }
    }

    /**
     * Installs one APK, or a whole split set (base first), in a single
     * PackageInstaller session. Android requires every part of a split
     * set to arrive in one session, signed by the same key; committing
     * parts separately would fail or install an incomplete app.
     */
    private void installApks(List<File> apks, String clonePackage, String label,
                             final AtomicBoolean jobCancel,
                             final EditorState buildEditor,
                             final AtomicBoolean installCommitted)
            throws IOException {
        if (apks == null || apks.isEmpty()) {
            throw new IOException("There is no APK to install.");
        }
        long totalBytes = 0;
        for (File apk : apks) {
            if (apk == null || !apk.isFile() || apk.length() == 0) {
                throw new IOException("An APK to install is missing or empty.");
            }
            totalBytes += apk.length();
        }
        PackageInstaller installer = getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(clonePackage);
        params.setAppLabel(label);
        params.setSize(totalBytes);
        int sessionId = installer.createSession(params);
        PackageInstaller.Session session = null;
        try {
            session = installer.openSession(sessionId);
            long writtenTotal = 0;
            for (int i = 0; i < apks.size(); i++) {
                File apk = apks.get(i);
                String sessionName = apks.size() == 1 ? "clone.apk"
                        : i == 0 ? "base.apk" : "split-" + i + ".apk";
                OutputStream out = session.openWrite(sessionName, 0, apk.length());
                try {
                    InputStream in = new BufferedInputStream(new FileInputStream(apk));
                    try {
                        byte[] buf = new byte[64 * 1024];
                        int n;
                        while ((n = in.read(buf)) != -1) {
                            if (jobCancel.get()) {
                                throw new IOException("Cancelled by user.");
                            }
                            out.write(buf, 0, n);
                            writtenTotal += n;
                            final int pct = totalBytes == 0 ? 100
                                    : (int) (writtenTotal * 100L / totalBytes);
                            runUi(new Runnable() {
                                @Override public void run() {
                                    if (editor == buildEditor && editorOpen
                                            && editorProgress != null) {
                                        editorProgress.setProgress(95 + pct * 5 / 100);
                                    }
                                }
                            });
                        }
                        out.flush();
                        session.fsync(out);
                    } finally {
                        in.close();
                    }
                } finally {
                    out.close();
                }
            }
            if (jobCancel.get()) throw new IOException("Cancelled by user.");
            Intent statusIntent = new Intent(this, InstallStatusReceiver.class);
            statusIntent.setAction(InstallStatusReceiver.ACTION_SESSION);
            android.app.PendingIntent pending = android.app.PendingIntent.getBroadcast(
                    this, sessionId, statusIntent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT
                            | android.app.PendingIntent.FLAG_MUTABLE);
            // Record the owning session in the pending record before
            // commit: after a restart this is how recovery knows
            // whether Android still knows the session, and how the
            // receiver tells this session's result from a stale one.
            recordPendingSession(clonePackage, sessionId);
            if (awaitingInstallEditor == buildEditor
                    && clonePackage.equals(awaitingInstallPackage)) {
                awaitingInstallSessionId = sessionId;
            }
            // Mark committed before commit(): if commit itself throws,
            // the session may still resolve through the receiver, which
            // then owns clearing the pending record.
            installCommitted.set(true);
            session.commit(pending.getIntentSender());
        } catch (IOException e) {
            try { installer.abandonSession(sessionId); } catch (Exception ignored) { }
            throw e;
        } catch (RuntimeException e) {
            try { installer.abandonSession(sessionId); } catch (Exception ignored) { }
            throw new IOException(safeMessage(e));
        } finally {
            if (session != null) session.close();
        }
    }

    private void copyStream(InputStream in, OutputStream out, long total,
                            AtomicBoolean cancelFlag, ProgressListener listener)
            throws IOException {
        try {
            BufferedInputStream bin = new BufferedInputStream(in);
            BufferedOutputStream bout = new BufferedOutputStream(out);
            byte[] buf = new byte[64 * 1024];
            long copied = 0;
            int lastPercent = -1;
            int n;
            while ((n = bin.read(buf)) != -1) {
                if (cancelFlag.get()) throw new IOException("Cancelled.");
                copied += n;
                if (copied > MAX_APK_BYTES) {
                    throw new IOException("This file is larger than the 1.5 GB safety limit.");
                }
                bout.write(buf, 0, n);
                if (listener != null && total > 0) {
                    int percent = (int) Math.min(100L, copied * 100L / total);
                    if (percent != lastPercent) {
                        lastPercent = percent;
                        listener.onProgress(percent, null);
                    }
                }
            }
            bout.flush();
        } finally {
            try { in.close(); } catch (Exception ignored) { }
            try { out.close(); } catch (Exception ignored) { }
        }
    }

    // ---------------------------------------------------------------- clones

    private void buildClones() {
        contentRoot.addView(Ui.title(this, "Clones"));
        contentRoot.addView(Ui.body(this,
                "Clones you built with CloneForge. The registry stores metadata only — "
                        + "signing keys stay encrypted on this device and are never exported."));

        LinearLayout actions = Ui.card(this);
        Button exportBtn = Ui.button(this, "Export registry (JSON)", false);
        exportBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("application/json");
                intent.putExtra(Intent.EXTRA_TITLE, "cloneforge-registry.json");
                try {
                    startActivityForResult(intent, REQ_EXPORT_REGISTRY);
                } catch (Exception e) {
                    toast("No file picker is available on this device.");
                }
            }
        });
        actions.addView(exportBtn);
        Button importBtn = Ui.button(this, "Import registry (JSON)", false);
        importBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("application/json");
                try {
                    startActivityForResult(intent, REQ_IMPORT_REGISTRY);
                } catch (Exception e) {
                    toast("No file picker is available on this device.");
                }
            }
        });
        actions.addView(importBtn);
        actions.addView(Ui.body(this,
                "Imports are size-capped at 20 MB, strictly validated, and merged by clone "
                        + "package name. Key material is rejected if present."));
        contentRoot.addView(actions);

        List<Registry.Entry> entries = registry.entries();
        contentRoot.addView(Ui.sectionTitle(this, "Registered clones (" + entries.size() + ")"));
        if (entries.isEmpty()) {
            LinearLayout empty = Ui.card(this);
            empty.addView(Ui.body(this,
                    "No clones registered yet. Create one from the Apps section or from an APK file."));
            Button go = Ui.button(this, "Browse apps", true);
            go.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { showSection("Apps"); }
            });
            empty.addView(go);
            contentRoot.addView(empty);
            return;
        }
        for (Registry.Entry e : entries) {
            contentRoot.addView(cloneRow(e, true));
        }
    }

    private LinearLayout cloneRow(final Registry.Entry e, boolean fullActions) {
        LinearLayout card = Ui.card(this);
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ImageView icon = new ImageView(this);
        AppItem cloneItem = findApp(e.clonePackage);
        AppItem originalItem = findApp(e.originalPackage);
        Drawable cloneIcon = cloneItem != null && cloneItem.icon != null
                ? cloneItem.icon
                : (originalItem != null ? originalItem.icon : null);
        if (cloneIcon != null) {
            icon.setImageDrawable(cloneIcon);
        } else {
            icon.setImageResource(android.R.drawable.sym_def_app_icon);
        }
        header.addView(icon, new LinearLayout.LayoutParams(Ui.dp(this, 48), Ui.dp(this, 48)));
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(Ui.dp(this, 12), 0, 0, 0);
        TextView name = Ui.text(this, e.label.length() == 0 ? e.clonePackage : e.label,
                16f, Ui.TEXT, true);
        name.setSingleLine(true);
        name.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(name);
        TextView pkg = Ui.text(this, e.clonePackage, 12f, Ui.FAINT, false);
        pkg.setSingleLine(true);
        pkg.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(pkg);
        header.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(header);

        boolean installed = isInstalled(e.clonePackage);
        AppItem original = findApp(e.originalPackage);
        boolean updateAvailable = original != null && original.versionCode > e.versionCode;

        LinearLayout badges = new LinearLayout(this);
        badges.setOrientation(LinearLayout.HORIZONTAL);
        badges.addView(Ui.badge(this, installed ? "INSTALLED" : "NOT INSTALLED",
                installed ? Ui.GREEN : Ui.RED_BRIGHT));
        if (updateAvailable) badges.addView(Ui.badge(this, "UPDATE AVAILABLE", Ui.GOLD_BRIGHT));
        if (e.harden) badges.addView(Ui.badge(this, "HARDENED", Ui.GOLD_BRIGHT));
        if (e.customIcon) badges.addView(Ui.badge(this, "CUSTOM ICON", Ui.GOLD_BRIGHT));
        if (!e.removedPermissions.isEmpty()) {
            badges.addView(Ui.badge(this,
                    "-" + e.removedPermissions.size() + " PERMISSIONS", Ui.RED_BRIGHT));
        }
        card.addView(badges);

        card.addView(Ui.kv(this, "Original", e.originalPackage));
        card.addView(Ui.kv(this, "Version",
                e.versionName + " (" + Ui.num(e.versionCode) + ")"));
        card.addView(Ui.kv(this, "Created", Ui.date(e.createdAt)));
        card.addView(Ui.kv(this, "Source",
                "file".equals(e.source) ? "APK file" : "Installed app"));

        if (!fullActions) return card;

        if (installed) {
            Button launch = Ui.button(this, "Launch clone", true);
            launch.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { launchPackage(e.clonePackage); }
            });
            card.addView(launch);
            Button settings = Ui.button(this, "Clone settings", false);
            settings.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { openAppSettings(e.clonePackage); }
            });
            card.addView(settings);
        }
        Button rebuild = Ui.button(this,
                updateAvailable ? "Update clone to v" + original.versionName : "Rebuild clone",
                updateAvailable);
        rebuild.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                AppItem orig = findApp(e.originalPackage);
                if (orig == null) {
                    infoDialog("Original not found",
                            "The original app (" + e.originalPackage + ") is not installed "
                                    + "in this profile, so the clone cannot be rebuilt from it. "
                                    + "Reinstall the original, or clone from an APK file instead.");
                    return;
                }
                startCloneFromInstalled(orig, e);
            }
        });
        card.addView(rebuild);
        if (installed) {
            Button uninstall = Ui.button(this, "Uninstall clone…", false);
            uninstall.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { requestUninstall(e.clonePackage); }
            });
            card.addView(uninstall);
        }
        Button remove = Ui.dangerButton(this, "Remove record");
        remove.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                confirm("Remove this record?",
                        "The registry entry for " + e.clonePackage + " will be deleted. "
                                + "The installed clone itself is not uninstalled. Its encrypted "
                                + "signing key is also deleted, so rebuilding later would create "
                                + "a new key and Android would refuse to update the old clone.",
                        "Remove record", new Runnable() {
                            @Override public void run() {
                                // Registry write (fsync) + keystore delete
                                // are I/O/IPC: keep them off the main thread.
                                submit(new Runnable() {
                                    @Override public void run() {
                                        try {
                                            // Never delete the key/icon
                                            // under a build or install
                                            // of this same clone: its
                                            // success would re-register
                                            // the record with the key
                                            // and staged icon gone.
                                            // Checked under the pending
                                            // lock so a build saving
                                            // its pending record cannot
                                            // slip between check and
                                            // delete.
                                            final String outcome;
                                            synchronized (InstallStatusReceiver
                                                    .PENDING_LOCK) {
                                            if (hasPendingClone(e.clonePackage)
                                                    || InstallStatusReceiver
                                                            .isLivePending(
                                                                    e.clonePackage)
                                                    || e.clonePackage.equals(
                                                            awaitingInstallPackage)
                                                    || (buildRunning
                                                            && buildingEditor
                                                                    != null
                                                            && e.clonePackage
                                                                    .equals(
                                                                    buildingEditor
                                                                    .clonePackage))) {
                                                runUi(new Runnable() {
                                                    @Override public void run() {
                                                        toast("Wait for the "
                                                                + "current build/"
                                                                + "install of "
                                                                + "this clone to "
                                                                + "finish before "
                                                                + "removing its "
                                                                + "record.");
                                                    }
                                                });
                                                return;
                                            }
                                            boolean removedRecord =
                                                    registry.remove(e.clonePackage);
                                            boolean keyDeleted =
                                                    keyManager.delete(e.clonePackage);
                                            deleteStoredCloneIcon(e.clonePackage);
                                            outcome = !removedRecord
                                                    ? "Record was already gone; "
                                                            + "key cleanup "
                                                            + (keyDeleted
                                                                    ? "done."
                                                                    : "failed.")
                                                    : keyDeleted
                                                            ? "Record removed."
                                                            : "Record removed, but its "
                                                                    + "signing key could "
                                                                    + "not be deleted.";
                                            }
                                            runUi(new Runnable() {
                                                @Override public void run() {
                                                    toast(outcome);
                                                    showSection("Clones");
                                                }
                                            });
                                        } catch (final Exception ex) {
                                            runUi(new Runnable() {
                                                @Override public void run() {
                                                    toast("Could not remove record: "
                                                            + safeMessage(ex));
                                                }
                                            });
                                        }
                                    }
                                });
                            }
                        });
            }
        });
        card.addView(remove);
        return card;
    }

    /**
     * Best-effort removal of a destination document after a failed or
     * cancelled write, so a truncated/partial file is not left behind
     * looking like a successful export. Returns true when removed.
     */
    private boolean deleteDestinationQuietly(Uri uri) {
        try {
            return DocumentsContract.deleteDocument(getContentResolver(), uri);
        } catch (Exception e) {
            return false;
        }
    }

    private void handleExportRegistry(final Uri uri) {
        submit(new Runnable() {
            @Override public void run() {
                try {
                    // Serialize before opening: "wt" truncates the picked
                    // file immediately, so a serialization failure must
                    // not destroy/delete the user's existing file.
                    String json = registry.toJson();
                    OutputStream out = getContentResolver().openOutputStream(uri, "wt");
                    if (out == null) throw new IOException("Could not open the destination file.");
                    Registry.writeAll(out, json);
                    runUi(new Runnable() {
                        @Override public void run() { toast("Registry exported."); }
                    });
                } catch (final Exception e) {
                    // "wt" already truncated the destination; do not leave
                    // the partial JSON behind as if it were an export.
                    final boolean removed = deleteDestinationQuietly(uri);
                    runUi(new Runnable() {
                        @Override public void run() {
                            infoDialog("Export failed", safeMessage(e)
                                    + (removed
                                            ? "\n\nThe partial file was removed."
                                            : "\n\nA partial file may remain "
                                                    + "where you saved it."));
                        }
                    });
                }
            }
        });
    }

    private void handleImportRegistry(final Uri uri) {
        submit(new Runnable() {
            @Override public void run() {
                try {
                    InputStream in = getContentResolver().openInputStream(uri);
                    if (in == null) throw new IOException("Could not open the selected file.");
                    String text = Registry.readAll(in, Registry.MAX_IMPORT_BYTES);
                    final int accepted = registry.importJson(text);
                    runUi(new Runnable() {
                        @Override public void run() {
                            toast(accepted == 0
                                    ? "No records imported (registry full "
                                            + "or file had none)."
                                    : "Imported " + accepted
                                            + " clone record(s).");
                            showSection("Clones");
                        }
                    });
                } catch (final Exception e) {
                    runUi(new Runnable() {
                        @Override public void run() {
                            infoDialog("Import rejected", safeMessage(e));
                        }
                    });
                }
            }
        });
    }

    // ---------------------------------------------------------------- extract

    private void buildExtract() {
        contentRoot.addView(Ui.title(this, "Extract"));
        contentRoot.addView(Ui.body(this,
                "Export an installed app's APK to a file you choose. Apps installed as split "
                        + "APKs are exported as a single .apks bundle (base + splits + "
                        + "metadata.json) so nothing is lost."));
        contentRoot.addView(Ui.sectionTitle(this, "Choose an app"));
        if (appsCache == null) {
            LinearLayout loading = Ui.card(this);
            loading.setGravity(Gravity.CENTER_HORIZONTAL);
            loading.addView(new ProgressBar(this));
            loading.addView(Ui.body(this, "Loading installed apps…"));
            contentRoot.addView(loading);
            loadAppsAsync(false);
            return;
        }
        List<AppItem> userApps = new ArrayList<AppItem>();
        for (AppItem item : appsCache) if (!item.system) userApps.add(item);
        Collections.sort(userApps, new Comparator<AppItem>() {
            @Override public int compare(AppItem a, AppItem b) {
                return a.label.compareToIgnoreCase(b.label);
            }
        });
        if (userApps.isEmpty()) {
            LinearLayout empty = Ui.card(this);
            empty.addView(Ui.body(this, "No user apps are installed in this profile."));
            contentRoot.addView(empty);
            return;
        }
        int shown = 0;
        for (final AppItem item : userApps) {
            if (shown++ >= MAX_RENDERED_ROWS) break;
            LinearLayout row = appRow(item, false);
            row.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { startExtract(item); }
            });
            contentRoot.addView(row);
        }
        if (userApps.size() > MAX_RENDERED_ROWS) {
            contentRoot.addView(Ui.body(this,
                    "Showing the first " + MAX_RENDERED_ROWS + " user apps alphabetically. "
                            + "You can also extract from any app's detail page in Apps."));
        }
    }

    private void startExtract(AppItem item) {
        // Refuse up front what CloneForge itself could not re-import:
        // exporting it would either fail mid-write (single APK cap in
        // copyStream) or produce a .apks bundle the importer rejects.
        if (item.sizeBytes > MAX_APK_BYTES) {
            infoDialog("Export too large",
                    "This app's APK set is larger than the 1.5 GB safety "
                            + "limit, so CloneForge will not export it.");
            return;
        }
        if (item.splitDirs != null && item.splitDirs.length > 64) {
            infoDialog("Export too large",
                    "This app has more than 64 split APKs, beyond the "
                            + "bundle limit CloneForge can re-import.");
            return;
        }
        pendingExtract = item;
        boolean splits = item.splitDirs != null && item.splitDirs.length > 0;
        // versionName is app-controlled and may contain '/' etc.;
        // never let it shape the suggested file name/path.
        String safeVersion = item.versionName.length() == 0 ? "1"
                : item.versionName.replaceAll("[^A-Za-z0-9._-]", "_");
        String safeName = item.packageName + "-" + safeVersion
                + (splits ? ".apks" : ".apk");
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(splits ? "application/octet-stream"
                : "application/vnd.android.package-archive");
        intent.putExtra(Intent.EXTRA_TITLE, safeName);
        try {
            startActivityForResult(intent, REQ_EXTRACT);
        } catch (Exception e) {
            pendingExtract = null;
            toast("No file picker is available on this device.");
        }
    }

    private void handleExtractDestination(final Uri uri) {
        final AppItem item = pendingExtract;
        pendingExtract = null;
        if (item == null) return;
        // The export stages in the cache: register before touching it
        // so a queued cache clear cannot delete the staging file
        // mid-export (F3). Released in the job's finally.
        if (!beginCacheUse()) {
            toast("Wait for the cache to finish clearing, then export "
                    + "again.");
            return;
        }
        final int seq = extractSeq.incrementAndGet();
        final AtomicBoolean jobCancel = new AtomicBoolean(false);
        extractCancel = jobCancel;
        extractRunning = true;
        final boolean splits = item.splitDirs != null && item.splitDirs.length > 0;
        final int dialogGen = showProgressDialog(
                splits ? "Exporting .apks bundle" : "Exporting APK", jobCancel);
        boolean submitted = submit(new Runnable() {
            @Override public void run() {
                File staging = new File(getCacheDir(),
                        "extract-staging-" + System.nanoTime() + ".tmp");
                boolean destinationOpened = false;
                try {
                    // Stage the export in the cache first when there is
                    // room: opening the destination with "wt" truncates
                    // whatever file the user picked immediately, so a
                    // cancelled/failed export used to destroy the previous
                    // file and leave a partial one in its place. With
                    // staging, the destination is only touched once the
                    // export is complete and known good.
                    boolean canStage = getCacheDir().getUsableSpace()
                            > item.sizeBytes + 16L * 1024L * 1024L;
                    if (canStage) {
                        writeExtract(item, splits, new FileOutputStream(staging),
                                jobCancel, dialogGen);
                        if (jobCancel.get() || seq != extractSeq.get()) {
                            throw new IOException("Cancelled.");
                        }
                        updateProgressDialog(dialogGen, 100, "Saving " + item.label + "…");
                        OutputStream raw = getContentResolver().openOutputStream(uri, "wt");
                        if (raw == null) throw new IOException("Could not open the destination file.");
                        destinationOpened = true;
                        copyStream(new FileInputStream(staging), raw, staging.length(),
                                jobCancel, null);
                    } else {
                        // Not enough cache space to stage a large export:
                        // write directly, but still remove the partial
                        // destination on failure/cancel below.
                        OutputStream raw = getContentResolver().openOutputStream(uri, "wt");
                        if (raw == null) throw new IOException("Could not open the destination file.");
                        destinationOpened = true;
                        writeExtract(item, splits, raw, jobCancel, dialogGen);
                    }
                    if (jobCancel.get() || seq != extractSeq.get()) {
                        throw new IOException("Cancelled.");
                    }
                    dismissProgressDialog(dialogGen);
                    runUi(new Runnable() {
                        @Override public void run() {
                            toast("Exported " + item.label + ".");
                        }
                    });
                } catch (final Exception e) {
                    // Only a destination we actually opened (and therefore
                    // truncated) needs partial-file cleanup.
                    final boolean removed = destinationOpened
                            && deleteDestinationQuietly(uri);
                    dismissProgressDialog(dialogGen);
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (!jobCancel.get() && seq == extractSeq.get()) {
                                infoDialog("Export failed", safeMessage(e)
                                        + (removed
                                                ? "\n\nThe partial file was removed."
                                                : ""));
                            } else {
                                toast(removed
                                        ? "Export cancelled. The partial file was removed."
                                        : "Export cancelled.");
                            }
                        }
                    });
                } finally {
                    staging.delete();
                    if (seq == extractSeq.get()) extractRunning = false;
                    endCacheUse();
                }
            }
        });
        if (!submitted) {
            extractRunning = false;
            endCacheUse();
            dismissProgressDialog(dialogGen);
            toast("Export could not start. Try again.");
        }
    }

    private void writeExtract(AppItem item, boolean splits, OutputStream raw,
                              final AtomicBoolean jobCancel,
                              final int dialogGen)
            throws Exception {
        if (!splits) {
            File base = new File(item.sourceDir);
            copyStream(new FileInputStream(base), raw, base.length(), jobCancel,
                    new ProgressListener() {
                        @Override public void onProgress(int percent, String m) {
                            updateProgressDialog(dialogGen, percent,
                                    "Exporting " + item.label + "… " + percent + "%");
                        }
                    });
        } else {
            writeApksBundle(item, raw, jobCancel, dialogGen);
        }
    }

    private void writeApksBundle(AppItem item, OutputStream raw,
                                 AtomicBoolean jobCancel,
                                 int dialogGen) throws Exception {
        ZipOutputStream zip = new ZipOutputStream(new BufferedOutputStream(raw));
        // APKs are already compressed; deflating them again (M10) only
        // burns CPU and can grow the bundle. Store-level zip entries.
        zip.setLevel(0);
        boolean finished = false;
        try {
            long total = Math.max(1L, item.sizeBytes);
            long done = 0;
            done += addToZip(zip, new File(item.sourceDir), "base.apk", done, total,
                    item, jobCancel, dialogGen);
            if (item.splitDirs != null) {
                for (String split : item.splitDirs) {
                    File f = new File(split);
                    done += addToZip(zip, f, f.getName(), done, total, item,
                            jobCancel, dialogGen);
                }
            }
            JSONObject meta = new JSONObject();
            meta.put("app", "CloneForge");
            meta.put("packageName", item.packageName);
            meta.put("label", item.label);
            meta.put("versionName", item.versionName);
            meta.put("versionCode", item.versionCode);
            meta.put("exportedAt", System.currentTimeMillis());
            JSONArray splitNames = new JSONArray();
            if (item.splitDirs != null) {
                for (String split : item.splitDirs) splitNames.put(new File(split).getName());
            }
            meta.put("splits", splitNames);
            zip.putNextEntry(new ZipEntry("metadata.json"));
            zip.write(meta.toString(2).getBytes("UTF-8"));
            zip.closeEntry();
            zip.flush();
            finished = true;
        } finally {
            if (finished) {
                zip.close();
            } else {
                // Aborted: close only the underlying stream. Closing the
                // ZipOutputStream would write a central directory and make
                // the partial bundle look like a valid, complete .apks.
                try { raw.close(); } catch (Exception ignored) { }
            }
        }
    }

    private long addToZip(ZipOutputStream zip, File file, String entryName,
                          long doneBefore, final long total, final AppItem item,
                          AtomicBoolean jobCancel, final int dialogGen)
            throws IOException {
        if (!file.isFile()) throw new IOException("Missing APK file: " + file.getName());
        zip.putNextEntry(new ZipEntry(entryName));
        InputStream in = new BufferedInputStream(new FileInputStream(file));
        long copied = 0;
        try {
            byte[] buf = new byte[64 * 1024];
            int n;
            int lastPercent = -1;
            while ((n = in.read(buf)) != -1) {
                if (jobCancel.get()) throw new IOException("Cancelled.");
                copied += n;
                if (doneBefore + copied > MAX_APK_BYTES) {
                    // sizeBytes is a cached stat; enforce the re-import
                    // cap on bytes actually written, as copyStream does
                    // for a single APK.
                    throw new IOException("This app is larger than the "
                            + "1.5 GB safety limit.");
                }
                zip.write(buf, 0, n);
                int percent = (int) Math.min(100L, (doneBefore + copied) * 100L / total);
                if (percent != lastPercent) {
                    lastPercent = percent;
                    updateProgressDialog(dialogGen, percent,
                            "Exporting " + item.label + "… " + percent + "%");
                }
            }
        } finally {
            in.close();
        }
        zip.closeEntry();
        return copied;
    }

    // ---------------------------------------------------------------- sandbox

    private DevicePolicyManager dpm() {
        return (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
    }

    private boolean isProfileOwner() {
        DevicePolicyManager dpm = dpm();
        return dpm != null && dpm.isProfileOwnerApp(getPackageName());
    }

    private void addToSandbox(String pkg) {
        boolean owner = sandboxProfileCountCache >= 0
                ? sandboxOwnerCache : isProfileOwner();
        if (owner) {
            installExistingInSandbox(pkg);
        } else {
            dialog("Sandbox not active here",
                    "Apps are added to the sandbox from inside the sandbox profile. "
                            + "Set up the sandbox first, then open CloneForge inside it "
                            + "(look for the badged CloneForge icon) and add apps there.")
                    .setPositiveButton("Open sandbox", new DialogInterface.OnClickListener() {
                        @Override public void onClick(DialogInterface d, int w) {
                            showSection("Sandbox");
                        }
                    })
                    .setNegativeButton("Cancel", null)
                    .show();
        }
    }

    private void installExistingInSandbox(final String pkg) {
        submit(new Runnable() {
            @Override public void run() {
                try {
                    if (Build.VERSION.SDK_INT < 28) {
                        throw new IOException("Adding existing packages to a profile "
                                + "requires Android 9 or newer.");
                    }
                    boolean ok = dpm().installExistingPackage(AdminReceiver.component(
                            MainActivity.this), pkg);
                    runUi(new Runnable() {
                        @Override public void run() {
                            if (ok) {
                                toast("Added " + pkg + " to the sandbox.");
                                appsCache = null;
                                loadAppsAsync(true);
                                if ("Sandbox".equals(section)) showSection("Sandbox");
                            } else {
                                infoDialog("Could not add app",
                                        "Android refused to install " + pkg + " into the "
                                                + "sandbox. It may not exist in the personal "
                                                + "profile, or policy may block it.");
                            }
                        }
                    });
                } catch (final Exception e) {
                    runUi(new Runnable() {
                        @Override public void run() {
                            infoDialog("Could not add app", safeMessage(e));
                        }
                    });
                }
            }
        });
    }

    private void buildSandbox() {
        contentRoot.addView(Ui.title(this, "Sandbox"));
        DevicePolicyManager dpm = dpm();
        // Rendered from inventory-thread state, not fresh DPM/UserManager
        // IPC on the main thread for every visit to this section.
        boolean owner = sandboxOwnerCache;
        int profiles = sandboxProfileCountCache < 0 ? 1 : sandboxProfileCountCache;
        boolean managed = sandboxManagedCache;
        if (sandboxProfileCountCache < 0) loadAppsAsync(false);

        Boolean inOther = sandboxInOtherProfileCache;
        int sandboxState = SandboxState.classify(owner, managed, profiles,
                inOther, sandboxProvisioningCache);

        LinearLayout status = Ui.card(this);
        status.addView(Ui.kv(this, "Profile owner here", owner ? "Yes" : "No"));
        status.addView(Ui.kv(this, "This is a managed profile", managed ? "Yes" : "No"));
        status.addView(Ui.kv(this, "User profiles on device", Ui.num(profiles)));
        if (!owner && profiles > 1) {
            status.addView(Ui.kv(this, "CloneForge in another profile",
                    inOther == null ? "Checking\u2026"
                            : inOther.booleanValue() ? "Yes" : "No"));
        }
        contentRoot.addView(status);

        if (sandboxState == SandboxState.OWNER_HERE) {
            buildSandboxControls(dpm);
        } else if (sandboxState == SandboxState.MANAGED_NOT_OWNER) {
            LinearLayout card = Ui.card(this);
            card.addView(Ui.text(this, "This profile is managed by another owner",
                    17f, Ui.TEXT, true));
            card.addView(Ui.body(this,
                    "You are inside a managed profile, but CloneForge is not its "
                            + "profile owner, so CloneForge cannot manage apps here or "
                            + "turn this into its sandbox. Open CloneForge in your "
                            + "personal profile to create its own sandbox, if Android "
                            + "allows one on this device."));
            contentRoot.addView(card);
        } else if (sandboxState == SandboxState.OTHER_PROFILE_WITH_CLONEFORGE) {
            LinearLayout card = Ui.card(this);
            card.addView(Ui.text(this, "CloneForge is in another profile",
                    17f, Ui.TEXT, true));
            card.addView(Ui.body(this,
                    "CloneForge is installed inside another profile on this device. "
                            + "Sandbox controls live in that copy: open it and manage "
                            + "apps there. If that copy reports it is not the profile "
                            + "owner, the profile belongs to another owner and "
                            + "CloneForge cannot manage it."));
            Button openInside = Ui.button(this, "Open CloneForge in the other profile", true);
            openInside.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { openCloneForgeInOtherProfile(); }
            });
            card.addView(openInside);
            contentRoot.addView(card);
        } else if (sandboxState
                == SandboxState.OTHER_PROFILE_WITHOUT_CLONEFORGE) {
            LinearLayout card = Ui.card(this);
            card.addView(Ui.text(this, "Another profile exists, but it is not "
                    + "CloneForge's sandbox", 17f, Ui.TEXT, true));
            card.addView(Ui.body(this,
                    "This device already has another user/work profile, and "
                            + "CloneForge is not installed inside it. That profile "
                            + "belongs to its own owner; CloneForge cannot take it "
                            + "over, install itself into it, or remove it."
                            + (sandboxProvisioningCache
                            ? "\n\nAndroid reports that creating a managed profile "
                                    + "is allowed right now, so you can try setting "
                                    + "up the CloneForge sandbox. Android makes the "
                                    + "final decision during setup."
                            : "\n\nAndroid allows one managed profile, and it does "
                                    + "not allow creating another one right now. To "
                                    + "use the CloneForge sandbox, first remove the "
                                    + "existing work profile in Android Settings "
                                    + "(or ask its owner to remove it) \u2014 that "
                                    + "deletes that profile's apps and data \u2014 "
                                    + "then come back here and create the sandbox. "
                                    + "Cloning and extraction work without a sandbox.")));
            if (SandboxState.canOfferProvisioning(sandboxState,
                    sandboxProvisioningCache)) {
                Button create = Ui.button(this, "Create sandbox profile", true);
                create.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) { provisionSandbox(); }
                });
                card.addView(create);
            }
            Button recheck = Ui.button(this, "Check again", false);
            recheck.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { refreshAll(); }
            });
            card.addView(recheck);
            contentRoot.addView(card);
        } else if (sandboxState == SandboxState.OTHER_PROFILE_UNKNOWN) {
            LinearLayout card = Ui.card(this);
            card.addView(Ui.text(this, "Checking the other profile",
                    17f, Ui.TEXT, true));
            card.addView(Ui.body(this,
                    "Another profile exists on this device. CloneForge has not "
                            + "verified yet whether it is installed inside that "
                            + "profile, so it will not claim a sandbox exists. "
                            + "Check again in a moment."));
            Button recheck = Ui.button(this, "Check again", true);
            recheck.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { refreshAll(); }
            });
            card.addView(recheck);
            contentRoot.addView(card);
        } else {
            LinearLayout card = Ui.card(this);
            card.addView(Ui.text(this, "Create the CloneForge Sandbox", 17f, Ui.TEXT, true));
            card.addView(Ui.body(this,
                    "The sandbox is an Android managed (work) profile managed by CloneForge. "
                            + "Apps inside it keep their original signature and splits, but have "
                            + "completely separate data, accounts and permissions. Split apps "
                            + "can also be cloned as a whole set, but a clone is re-signed; "
                            + "the sandbox is the safer home for apps that verify their own "
                            + "signature.\n\n"
                            + "Android will walk you through setup and may ask you to set a "
                            + "screen lock. Some devices or existing work profiles can prevent "
                            + "creating another managed profile."));
            boolean allowed = sandboxProvisioningCache;
            Button create = Ui.button(this, "Create sandbox profile", true);
            create.setEnabled(allowed);
            create.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { provisionSandbox(); }
            });
            card.addView(create);
            if (!allowed) {
                card.addView(Ui.body(this,
                        "Android reports that managed-profile provisioning is not allowed on "
                                + "this device right now (for example, a work profile already "
                                + "exists, or the device is fully managed)."));
            }
            contentRoot.addView(card);
        }

        LinearLayout notes = Ui.card(this);
        notes.addView(Ui.text(this, "Good to know", 16f, Ui.TEXT, true));
        notes.addView(Ui.body(this,
                "• Sandbox apps cannot read personal-profile app data, and the reverse is "
                        + "also true.\n"
                        + "• Removing the sandbox deletes every app and all data inside it.\n"
                        + "• CloneForge never sends sandbox data anywhere; there is no network "
                        + "permission in the app."));
        contentRoot.addView(notes);
    }

    private void provisionSandbox() {
        Intent intent = new Intent(DevicePolicyManager.ACTION_PROVISION_MANAGED_PROFILE);
        intent.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME,
                AdminReceiver.component(this));
        intent.putExtra("android.app.extra.PROVISIONING_SKIP_ENCRYPTION", true);
        try {
            startActivityForResult(intent, REQ_PROVISION);
        } catch (Exception e) {
            infoDialog("Setup could not start",
                    "Android could not start managed-profile setup.\n\n" + safeMessage(e));
        }
    }

    private void openCloneForgeInOtherProfile() {
        // LauncherApps profile/activity queries are IPC; do them off the
        // main thread and only start the activity back on it.
        submit(new Runnable() {
            @Override public void run() {
                try {
                    LauncherApps launcherApps =
                            (LauncherApps) getSystemService(LAUNCHER_APPS_SERVICE);
                    UserHandle mine = android.os.Process.myUserHandle();
                    for (final UserHandle profile : launcherApps.getProfiles()) {
                        if (profile.equals(mine)) continue;
                        List<LauncherActivityInfo> activities =
                                launcherApps.getActivityList(getPackageName(), profile);
                        if (activities != null && !activities.isEmpty()) {
                            final ComponentName component =
                                    activities.get(0).getComponentName();
                            runUi(new Runnable() {
                                @Override public void run() {
                                    try {
                                        LauncherApps apps = (LauncherApps)
                                                getSystemService(LAUNCHER_APPS_SERVICE);
                                        apps.startMainActivity(component, profile, null, null);
                                    } catch (Exception e) {
                                        infoDialog("Could not open sandbox copy",
                                                safeMessage(e));
                                    }
                                }
                            });
                            return;
                        }
                    }
                    runUi(new Runnable() {
                        @Override public void run() {
                            sandboxInOtherProfileCache = Boolean.FALSE;
                            infoDialog("Not found in the other profile",
                                    "CloneForge is not installed inside the other "
                                            + "profile, so that profile is not "
                                            + "CloneForge's sandbox. CloneForge cannot "
                                            + "install itself into another owner's "
                                            + "profile. See the Sandbox section for the "
                                            + "next step.");
                        }
                    });
                } catch (final Exception e) {
                    runUi(new Runnable() {
                        @Override public void run() {
                            infoDialog("Could not open sandbox copy", safeMessage(e));
                        }
                    });
                }
            }
        });
    }

    private void buildSandboxControls(final DevicePolicyManager dpm) {
        final ComponentName admin = AdminReceiver.component(this);

        LinearLayout intro = Ui.card(this);
        intro.addView(Ui.text(this, "You are inside the sandbox", 17f, Ui.TEXT, true));
        intro.addView(Ui.body(this,
                "This copy of CloneForge manages the CloneForge Sandbox profile. Changes "
                        + "below affect only apps inside this profile."));
        Button enable = Ui.button(this, "Enable profile", false);
        enable.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                submit(new Runnable() {
                    @Override public void run() {
                        try {
                            dpm.setProfileName(admin, "CloneForge Sandbox");
                            dpm.setProfileEnabled(admin);
                            runUi(new Runnable() {
                                @Override public void run() {
                                    toast("Sandbox profile enabled.");
                                }
                            });
                        } catch (final Exception e) {
                            runUi(new Runnable() {
                                @Override public void run() {
                                    infoDialog("Could not enable profile", safeMessage(e));
                                }
                            });
                        }
                    }
                });
            }
        });
        intro.addView(enable);
        contentRoot.addView(intro);

        // Add apps
        contentRoot.addView(Ui.sectionTitle(this, "Add apps to the sandbox"));
        LinearLayout addCard = Ui.card(this);
        Button pick = Ui.button(this, "Pick from personal-profile apps", true);
        pick.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { pickPersonalAppForSandbox(); }
        });
        addCard.addView(pick);
        final EditText manual = Ui.input(this, "Or type a package name", "");
        manual.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        addCard.addView(manual);
        Button addManual = Ui.button(this, "Add typed package", false);
        addManual.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String pkg = manual.getText().toString().trim();
                if (!Registry.isValidPackage(pkg)) {
                    toast("That is not a valid package name.");
                    return;
                }
                installExistingInSandbox(pkg);
            }
        });
        addCard.addView(addManual);
        contentRoot.addView(addCard);

        // Apps in profile
        contentRoot.addView(Ui.sectionTitle(this, "Apps in this profile"));
        if (appsCache == null) {
            LinearLayout loading = Ui.card(this);
            loading.setGravity(Gravity.CENTER_HORIZONTAL);
            loading.addView(new ProgressBar(this));
            loading.addView(Ui.body(this, "Loading profile apps…"));
            contentRoot.addView(loading);
            loadAppsAsync(false);
        } else {
            int shown = 0;
            for (AppItem item : appsCache) {
                if (item.system || getPackageName().equals(item.packageName)) continue;
                if (shown++ >= MAX_RENDERED_ROWS) break;
                contentRoot.addView(sandboxAppRow(dpm, admin, item));
            }
            if (shown == 0) {
                LinearLayout empty = Ui.card(this);
                empty.addView(Ui.body(this,
                        "No user apps in the sandbox yet. Add one above."));
                contentRoot.addView(empty);
            }
        }

        // Permission policy
        contentRoot.addView(Ui.sectionTitle(this, "Permission policy"));
        LinearLayout policyCard = Ui.card(this);
        policyCard.addView(Ui.body(this,
                "How runtime permission requests from sandbox apps are handled by default."));
        Spinner policy = new Spinner(this);
        ArrayAdapter<String> policyAdapter = new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_item,
                new String[]{"Prompt the user", "Auto-grant", "Auto-deny"});
        policyAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        policy.setAdapter(policyAdapter);
        int current = sandboxPolicyCache;
        policy.setSelection(current == DevicePolicyManager.PERMISSION_POLICY_AUTO_GRANT ? 1
                : current == DevicePolicyManager.PERMISSION_POLICY_AUTO_DENY ? 2 : 0);
        policy.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                int value = pos == 1 ? DevicePolicyManager.PERMISSION_POLICY_AUTO_GRANT
                        : pos == 2 ? DevicePolicyManager.PERMISSION_POLICY_AUTO_DENY
                        : DevicePolicyManager.PERMISSION_POLICY_PROMPT;
                submit(new Runnable() {
                    @Override public void run() {
                        try {
                            if (dpm.getPermissionPolicy(admin) != value) {
                                dpm.setPermissionPolicy(admin, value);
                                runUi(new Runnable() {
                                    @Override public void run() {
                                        sandboxPolicyCache = value;
                                        toast("Permission policy updated.");
                                    }
                                });
                            }
                        } catch (final Exception e) {
                            runUi(new Runnable() {
                                @Override public void run() {
                                    toast("Could not set policy: " + safeMessage(e));
                                }
                            });
                        }
                    }
                });
            }
            @Override public void onNothingSelected(AdapterView<?> parent) { }
        });
        policyCard.addView(policy);
        contentRoot.addView(policyCard);

        // Restrictions
        contentRoot.addView(Ui.sectionTitle(this, "Profile restrictions"));
        LinearLayout restrictions = Ui.card(this);
        restrictions.addView(restrictionRow(dpm, admin, restrictionShareCache,
                "Block sharing into the sandbox",
                "Personal-profile apps cannot share content into sandbox apps.",
                UserManager.DISALLOW_SHARE_INTO_MANAGED_PROFILE));
        restrictions.addView(restrictionRow(dpm, admin, restrictionClipboardCache,
                "Block cross-profile copy and paste",
                "Clipboard content cannot move between profiles.",
                UserManager.DISALLOW_CROSS_PROFILE_COPY_PASTE));
        restrictions.addView(restrictionRow(dpm, admin, restrictionUnknownSourcesCache,
                "Block unknown-source installs",
                "Apps from unknown sources cannot be installed in this profile.",
                UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES));
        contentRoot.addView(restrictions);

        // Cross-profile intents
        contentRoot.addView(Ui.sectionTitle(this, "Cross-profile links and sharing"));
        LinearLayout cross = Ui.card(this);
        cross.addView(Ui.body(this,
                "Allow web links (VIEW) and shared text (SEND) to cross between the personal "
                        + "profile and the sandbox in both directions."));
        Button enableCross = Ui.button(this, "Enable cross-profile VIEW and SEND", false);
        enableCross.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                submit(new Runnable() {
                    @Override public void run() {
                try {
                    int flags = DevicePolicyManager.FLAG_MANAGED_CAN_ACCESS_PARENT
                            | DevicePolicyManager.FLAG_PARENT_CAN_ACCESS_MANAGED;
                    IntentFilter view = new IntentFilter(Intent.ACTION_VIEW);
                    view.addCategory(Intent.CATEGORY_DEFAULT);
                    view.addCategory(Intent.CATEGORY_BROWSABLE);
                    view.addDataScheme("http");
                    view.addDataScheme("https");
                    dpm.addCrossProfileIntentFilter(admin, view, flags);
                    IntentFilter send = new IntentFilter(Intent.ACTION_SEND);
                    send.addCategory(Intent.CATEGORY_DEFAULT);
                    send.addDataType("text/plain");
                    dpm.addCrossProfileIntentFilter(admin, send, flags);
                    runUi(new Runnable() {
                        @Override public void run() {
                            toast("Cross-profile VIEW and SEND enabled.");
                        }
                    });
                } catch (final Exception e) {
                    runUi(new Runnable() {
                        @Override public void run() {
                            infoDialog("Could not enable cross-profile intents",
                                    safeMessage(e));
                        }
                    });
                }
                    }
                });
            }
        });
        cross.addView(enableCross);
        Button clearCross = Ui.button(this, "Clear cross-profile intent filters", false);
        clearCross.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                submit(new Runnable() {
                    @Override public void run() {
                        try {
                            dpm.clearCrossProfileIntentFilters(admin);
                            runUi(new Runnable() {
                                @Override public void run() {
                                    toast("Cross-profile intent filters cleared.");
                                }
                            });
                        } catch (final Exception e) {
                            runUi(new Runnable() {
                                @Override public void run() {
                                    infoDialog("Could not clear filters", safeMessage(e));
                                }
                            });
                        }
                    }
                });
            }
        });
        cross.addView(clearCross);
        contentRoot.addView(cross);

        // Remove sandbox
        contentRoot.addView(Ui.sectionTitle(this, "Danger zone"));
        LinearLayout danger = Ui.card(this);
        danger.addView(Ui.body(this,
                "Removing the sandbox permanently deletes this profile, every app inside it, "
                        + "and all of their data. This cannot be undone."));
        Button remove = Ui.dangerButton(this, "Remove sandbox…");
        remove.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { confirmRemoveSandbox(dpm); }
        });
        danger.addView(remove);
        contentRoot.addView(danger);
    }

    private boolean suppressRestrictionCallback;

    private LinearLayout restrictionRow(final DevicePolicyManager dpm,
                                        final ComponentName admin,
                                        boolean on,
                                        String label, String sub, final String key) {
        return Ui.switchRow(this, label, sub, on, new Switch.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(final CompoundButton b,
                                                   final boolean checked) {
                if (suppressRestrictionCallback) return;
                submit(new Runnable() {
                    @Override public void run() {
                        try {
                            if (checked) dpm.addUserRestriction(admin, key);
                            else dpm.clearUserRestriction(admin, key);
                            runUi(new Runnable() {
                                @Override public void run() {
                                    if (UserManager.DISALLOW_SHARE_INTO_MANAGED_PROFILE
                                            .equals(key)) {
                                        restrictionShareCache = checked;
                                    } else if (UserManager
                                            .DISALLOW_CROSS_PROFILE_COPY_PASTE.equals(key)) {
                                        restrictionClipboardCache = checked;
                                    } else if (UserManager
                                            .DISALLOW_INSTALL_UNKNOWN_SOURCES.equals(key)) {
                                        restrictionUnknownSourcesCache = checked;
                                    }
                                    toast("Restriction "
                                            + (checked ? "enabled." : "disabled."));
                                }
                            });
                        } catch (final Exception e) {
                            runUi(new Runnable() {
                                @Override public void run() {
                                    toast("Could not change restriction: "
                                            + safeMessage(e));
                                    // Revert without re-firing the listener
                                    // (which would retry the opposite change).
                                    suppressRestrictionCallback = true;
                                    b.setChecked(!checked);
                                    suppressRestrictionCallback = false;
                                }
                            });
                        }
                    }
                });
            }
        });
    }

    private LinearLayout sandboxAppRow(final DevicePolicyManager dpm,
                                       final ComponentName admin, final AppItem item) {
        LinearLayout card = Ui.card(this);
        card.addView(appRow(item, false));
        // Resolved on the inventory thread, not per-row DPM IPC here.
        boolean hidden = item.hiddenInProfile;
        boolean suspended = item.suspendedInProfile;
        LinearLayout badges = new LinearLayout(this);
        badges.setOrientation(LinearLayout.HORIZONTAL);
        if (hidden) badges.addView(Ui.badge(this, "FROZEN", Ui.RED_BRIGHT));
        if (suspended) badges.addView(Ui.badge(this, "SUSPENDED", Ui.GOLD_BRIGHT));
        if (badges.getChildCount() > 0) card.addView(badges);

        final boolean isHidden = hidden;
        Button freeze = Ui.button(this, isHidden ? "Unfreeze app" : "Freeze app", false);
        freeze.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                submit(new Runnable() {
                    @Override public void run() {
                        try {
                            final boolean ok = dpm.setApplicationHidden(
                                    admin, item.packageName, !isHidden);
                            runUi(new Runnable() {
                                @Override public void run() {
                                    toast(ok ? (isHidden ? "App unfrozen." : "App frozen.")
                                            : "Android refused to change this app's "
                                                    + "hidden state.");
                                    appsCache = null;
                                    installedPackages = null;
                                    loadAppsAsync(true);
                                    showSection("Sandbox");
                                }
                            });
                        } catch (final Exception e) {
                            runUi(new Runnable() {
                                @Override public void run() {
                                    infoDialog("Freeze failed", safeMessage(e));
                                }
                            });
                        }
                    }
                });
            }
        });
        card.addView(freeze);

        final boolean isSuspended = suspended;
        Button suspend = Ui.button(this, isSuspended ? "Unsuspend app" : "Suspend app", false);
        suspend.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                submit(new Runnable() {
                    @Override public void run() {
                        try {
                            String[] failed = dpm.setPackagesSuspended(admin,
                                    new String[]{item.packageName}, !isSuspended);
                            final boolean refused = failed != null && failed.length > 0;
                            runUi(new Runnable() {
                                @Override public void run() {
                                    toast(refused
                                            ? "Android refused to change this app's "
                                                    + "suspended state."
                                            : (isSuspended ? "App unsuspended."
                                                    : "App suspended."));
                                    appsCache = null;
                                    installedPackages = null;
                                    loadAppsAsync(true);
                                    showSection("Sandbox");
                                }
                            });
                        } catch (final Exception e) {
                            runUi(new Runnable() {
                                @Override public void run() {
                                    infoDialog("Suspend failed", safeMessage(e));
                                }
                            });
                        }
                    }
                });
            }
        });
        card.addView(suspend);

        Button clearData = Ui.button(this, "Reset app data…", false);
        if (Build.VERSION.SDK_INT < 28) {
            // clearApplicationUserData and its listener are API 28 and
            // minSdk is 26: referencing them on Android 8.0/8.1 throws
            // NoSuchMethodError/NoClassDefFoundError, which are Errors
            // catch (Exception) cannot catch. Disable with an
            // explanation, the same guard installExistingInSandbox
            // uses for its API 28 call.
            clearData.setEnabled(false);
            clearData.setAlpha(0.55f);
            card.addView(clearData);
            card.addView(Ui.body(this,
                    "Resetting sandbox app data requires Android 9 or newer."));
        } else {
            clearData.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    confirm("Reset data for " + item.label + "?",
                            "All data of this app inside the sandbox will be deleted, as if it "
                                    + "had just been installed. The personal-profile copy is "
                                    + "not affected.",
                            "Reset data", new Runnable() {
                                @Override public void run() {
                                    try {
                                        dpm.clearApplicationUserData(admin, item.packageName,
                                                executor,
                                                new DevicePolicyManager.OnClearApplicationUserDataListener() {
                                                    @Override public void onApplicationUserDataCleared(
                                                            String packageName, final boolean ok) {
                                                        runUi(new Runnable() {
                                                            @Override public void run() {
                                                                toast(ok
                                                                        ? "App data reset."
                                                                        : "Android could not reset this app's data.");
                                                            }
                                                        });
                                                    }
                                                });
                                    } catch (Exception e) {
                                        infoDialog("Reset failed", safeMessage(e));
                                    }
                                }
                            });
                }
            });
            card.addView(clearData);
        }

        Button launch = Ui.button(this, "Launch in sandbox", false);
        launch.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { launchPackage(item.packageName); }
        });
        card.addView(launch);
        return card;
    }

    private void pickPersonalAppForSandbox() {
        // LauncherApps profile/activity enumeration is IPC across every
        // profile; keep it off the main thread, show the picker on it.
        submit(new Runnable() {
            @Override public void run() {
                final List<String> labels = new ArrayList<String>();
                final List<String> packages = new ArrayList<String>();
                try {
                    LauncherApps launcherApps =
                            (LauncherApps) getSystemService(LAUNCHER_APPS_SERVICE);
                    UserHandle mine = android.os.Process.myUserHandle();
                    Set<String> seen = new HashSet<String>();
                    for (UserHandle profile : launcherApps.getProfiles()) {
                        if (profile.equals(mine)) continue;
                        List<LauncherActivityInfo> activities =
                                launcherApps.getActivityList(null, profile);
                        if (activities == null) continue;
                        for (LauncherActivityInfo info : activities) {
                            String pkg = info.getComponentName().getPackageName();
                            if (seen.contains(pkg) || getPackageName().equals(pkg)) continue;
                            seen.add(pkg);
                            CharSequence label = info.getLabel();
                            labels.add((label == null ? pkg : label.toString()) + "\n" + pkg);
                            packages.add(pkg);
                        }
                    }
                } catch (Exception ignored) {
                    // Fall through to the manual-entry guidance below.
                }
                runUi(new Runnable() {
                    @Override public void run() {
                        if (packages.isEmpty()) {
                            infoDialog("No personal apps listed",
                                    "Android did not list launchable personal-profile apps "
                                            + "from here. Type the package name in the field "
                                            + "below instead.");
                            return;
                        }
                        dialog("Add to sandbox", null)
                                .setItems(labels.toArray(new CharSequence[labels.size()]),
                                        new DialogInterface.OnClickListener() {
                                            @Override public void onClick(
                                                    DialogInterface d, int which) {
                                                installExistingInSandbox(
                                                        packages.get(which));
                                            }
                                        })
                                .setNegativeButton("Cancel", null)
                                .show();
                    }
                });
            }
        });
    }

    private void confirmRemoveSandbox(final DevicePolicyManager dpm) {
        final EditText input = new EditText(this);
        input.setHint("Type REMOVE to confirm");
        input.setSingleLine(true);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(Ui.dp(this, 22), Ui.dp(this, 8), Ui.dp(this, 22), Ui.dp(this, 8));
        box.addView(Ui.body(this,
                "This permanently deletes the CloneForge Sandbox profile and everything "
                        + "inside it. Type REMOVE to confirm."));
        box.addView(input);
        dialog("Remove sandbox?", null)
                .setView(box)
                .setPositiveButton("Remove sandbox", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        if (!"REMOVE".equals(input.getText().toString().trim())) {
                            toast("Confirmation text did not match. Sandbox was not removed.");
                            return;
                        }
                        submit(new Runnable() {
                            @Override public void run() {
                                try {
                                    dpm.wipeData(0);
                                } catch (final Exception e) {
                                    runUi(new Runnable() {
                                        @Override public void run() {
                                            infoDialog("Removal failed",
                                                    safeMessage(e));
                                        }
                                    });
                                }
                            }
                        });
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ---------------------------------------------------------------- guide

    private void guideSection(String title, String body) {
        contentRoot.addView(Ui.sectionTitle(this, title));
        LinearLayout card = Ui.card(this);
        card.addView(Ui.body(this, body));
        contentRoot.addView(card);
    }

    private void buildGuide() {
        contentRoot.addView(Ui.title(this, "Guide"));
        contentRoot.addView(Ui.body(this,
                "Everything CloneForge does happens on this device. There is no account, "
                        + "no network permission, and no tracking."));

        guideSection("Setup",
                "CloneForge needs Android 8.0 (API 26) or newer and roughly twice the "
                        + "original app's size in free storage while a clone is prepared. "
                        + "No setup is needed for cloning and extraction. Android may ask you to allow "
                        + "CloneForge to install apps the first time you build a clone; that "
                        + "permission is used only for clones you explicitly build. The sandbox "
                        + "is optional and is set up from the Sandbox section — Android guides "
                        + "you through creating the managed profile and may require a screen lock.");

        guideSection("Cloning an app",
                "Open Apps, tap an app, then “Clone this app”. Apps installed as a base APK "
                        + "plus split APKs are cloned as a whole set: every part is rewritten "
                        + "with one clone identity and installed together in a single install. "
                        + "You can also clone from a file with “Clone from APK / .apks file” on the "
                        + "dashboard — a single APK, or a full .apks bundle containing base and "
                        + "splits. A lone split file cannot be cloned, because it has no base "
                        + "APK; the editor explains this and disables building. In the editor you "
                        + "choose the clone's name, an optional badge added after the name, and its "
                        + "package name. You can also pick a custom icon image for the "
                        + "clone; it is centre-cropped to a square, previewed in the editor, "
                        + "and remembered for rebuilds. Apps whose launcher icon is "
                        + "vector-only cannot have it replaced safely, and the build stops "
                        + "with an explanation instead of producing a broken clone; keep "
                        + "the original icon for those. Generated package names keep the "
                        + "same length as the original; "
                        + "you can regenerate or type your own, and CloneForge validates "
                        + "it live. Then pick any permissions to strip, decide on hardening, and "
                        + "tap “Build and install clone”. The clone is rebuilt and signed locally "
                        + "with its own key, and Android asks you to confirm installation.\n\n"
                        + "Each clone has completely separate data from the original. When the "
                        + "original app updates, the Clones section flags “UPDATE AVAILABLE” and "
                        + "can rebuild the clone with the same name, package and key, so Android "
                        + "treats it as an update of the same clone.");

        guideSection("The sandbox",
                "The sandbox is an Android managed (work) profile managed by CloneForge. Apps "
                        + "inside keep their original signature and split APKs, but their data, "
                        + "accounts and permissions are fully separate from the personal profile. "
                        + "After setup, open the badged CloneForge icon inside the sandbox to add "
                        + "apps, freeze or suspend them, reset their data, set the permission "
                        + "policy, and control sharing and clipboard restrictions between "
                        + "profiles. Removing the sandbox deletes the whole profile and everything "
                        + "in it, after a typed confirmation.\n\n"
                        + "If this device already has a work profile that CloneForge is "
                        + "not installed in, that profile is not CloneForge's sandbox: "
                        + "CloneForge cannot take it over or install itself into it. "
                        + "The Sandbox section explains the next step for your device.");

        guideSection("Extracting APKs",
                "In Extract, tap an app and choose where to save. Single-APK apps export as "
                        + ".apk. Split apps export as one .apks bundle containing base.apk, every "
                        + "split, and metadata.json describing the package, so the full app can be "
                        + "reinstalled or archived without losing pieces — and a bundle you "
                        + "extracted can later be picked with “Clone from APK / .apks file” to clone "
                        + "the whole set. Extraction only copies files; it does not modify the "
                        + "installed app.");

        guideSection("Permissions",
                "CloneForge requests only what it needs: seeing installed packages (to list "
                        + "apps), installing packages (your clones, with Android's confirmation), "
                        + "and requesting uninstalls (always confirmed by Android). It declares no "
                        + "network permission at all, and does not request contacts, messages, "
                        + "location, camera, microphone, or accessibility control. Files are "
                        + "accessed only through Android's document picker, only for files you "
                        + "choose; CloneForge declares no broad storage permission. Its own "
                        + "signature-level permission guards the internal install-result "
                        + "broadcast so other apps cannot spoof a successful install, and the "
                        + "work-profile (device-admin) role exists only inside the sandbox "
                        + "profile you create. Runtime permissions must be granted to a clone "
                        + "separately; the original's grants do not carry over.\n\n"
                        + "In the clone editor you can strip permissions from a clone. Dangerous "
                        + "permissions are highlighted. Removing a permission an app truly needs "
                        + "can break features or cause crashes, so test the clone after building. "
                        + "Hardening also removes Internet, package-query and package "
                        + "install/delete permissions, disables backup, and blocks "
                        + "cleartext traffic in the clone.");

        guideSection("Data safety",
                "Clone signing keys are generated per clone, encrypted with AES-GCM, and the "
                        + "wrapping key lives in AndroidKeyStore. Keys are never exported, logged, "
                        + "or included in registry exports. The registry stores metadata only "
                        + "(names, packages, versions, options) and exports as JSON you control. "
                        + "Backups of CloneForge's own data are disabled. If you remove a clone's "
                        + "record, its key is deleted too, and a later rebuild will have a new key "
                        + "that Android will not accept as an update of the old clone. Clearing "
                        + "the whole registry in Settings is different: records are deleted but "
                        + "keys are kept, so rebuilding the same clone package can still update "
                        + "it. If you uninstall CloneForge or clear its data, the keys are gone "
                        + "for good; CloneForge never silently replaces an unreadable key.");

        guideSection("Managing clones",
                "The Clones section lists every registered clone with its installed and "
                        + "update status. Rebuild reuses the same name, package, key and "
                        + "custom icon, so Android installs it as an update and keeps the "
                        + "clone's data; update the original app first. Export registry "
                        + "writes the records (never signing keys or icon images) to a JSON "
                        + "file you choose. Import merges records by clone package name; it "
                        + "does not restore signing keys, custom icon images, or clone data, "
                        + "so after importing on another device you may need to pick a custom "
                        + "icon again and rebuilds cannot update clones made elsewhere. "
                        + "Remove record deletes that clone's record and its signing key; "
                        + "uninstalling the clone itself is done from the launcher or "
                        + "Android Settings and does not affect the original app.");

        guideSection("Navigation and Back",
                "Use the menu button to open every section. Back moves one step "
                        + "back inside the app. In the clone editor, Back asks before "
                        + "discarding unsaved changes or cancelling a running build. "
                        + "On the dashboard, Back asks whether you want to stay or exit, "
                        + "so the app never closes by accident.");

        guideSection("Troubleshooting",
                "• Install conflict: a package with the clone's name already exists with a "
                        + "different signature. Uninstall it first, or generate another package "
                        + "name.\n"
                        + "• Clone crashes on launch: the app may verify its signature or package "
                        + "name, run integrity checks, or need a removed permission. Try again "
                        + "without removing permissions, or use the sandbox, which keeps the "
                        + "original signature.\n"
                        + "• “This file is a split APK”: a lone split has no base APK and cannot "
                        + "be cloned, so building is disabled. Clone the installed app (its "
                        + "whole split set is cloned together) or pick a full .apks bundle.\n"
                        + "• Split set inspection failed: a part of the installed set is missing "
                        + "or unreadable, so CloneForge refuses to clone an incomplete set. "
                        + "Reinstall the app, or use the sandbox.\n"
                        + "• Sandbox setup unavailable: another work profile may already exist, or "
                        + "the device is fully managed by an organization.\n"
                        + "• Building says an earlier install has not finished, or offers to "
                        + "clear an unfinished install record: if the device restarted, or "
                        + "CloneForge was closed by Android, while the system install "
                        + "confirmation was waiting, the install result may never arrive. "
                        + "CloneForge checks on startup and when you tap “Build and install "
                        + "clone” again: if the clone did install, its record is restored "
                        + "automatically. If the earlier install session is gone, was never "
                        + "handed to Android, or has been unfinished for over 30 minutes, "
                        + "CloneForge offers “Clear and build” — only confirm when no system "
                        + "install prompt for that clone is waiting. Clearing removes the "
                        + "unfinished record and its staged icon; it does not uninstall "
                        + "anything. An install that is still running is never cleared this "
                        + "way: finish or cancel it in the system installer first.\n"
                        + "• Sign-in fails inside a clone: some services bind accounts to the "
                        + "original signature. The sandbox keeps the original signature and "
                        + "usually works better for those apps.\n"
                        + "• Android blocks the install: allow “install unknown apps” for "
                        + "CloneForge, then retry. A signature conflict means a copy with "
                        + "the same package identity but a different key already exists.\n"
                        + "• The clone shows no data from the original: that is expected; "
                        + "clones start empty. Sign in again inside the clone.\n"
                        + "• Links open the wrong copy, or notifications arrive twice or "
                        + "not at all: each copy registers its own links and notification "
                        + "channels. Clear the remembered default in Android Settings "
                        + "under “Open by default”, and check the clone's notification "
                        + "permission and battery settings.\n"
                        + "• CloneForge cannot see an app: work-profile and secondary-user "
                        + "apps are listed only in their own profile; open CloneForge "
                        + "there. Some system apps are hidden because they cannot be "
                        + "cloned safely.\n"
                        + "• Preparation seems stuck: large apps take time. Keep "
                        + "CloneForge in the foreground; if it truly stops, cancel and "
                        + "retry with more free storage.");

        guideSection("Limits, honestly",
                "Cloning rebuilds and re-signs an app, so anything bound to the original "
                        + "signature — some sign-in, licensing, payment and integrity checks — can "
                        + "refuse to work in a clone, including in a cloned split set. Split-APK "
                        + "apps are cloned as a whole set (base plus every split, installed "
                        + "together), never from the base alone, and a lone split file cannot be "
                        + "cloned at all. Very large APK files and split sets (over 1.5 GB in "
                        + "total) are rejected for safety. CloneForge cannot copy another app's "
                        + "private data into a clone or into the sandbox; each copy starts fresh, "
                        + "by Android's design. The sandbox remains the alternative that keeps "
                        + "the original signature.\n\n"
                        + "A content:// URI hardcoded in an app's code still names the "
                        + "original app's provider authority and is not rewritten, even "
                        + "though the provider authorities declared in the manifest are. "
                        + "Such a clone may read or write the original app's provider "
                        + "data, be denied access, or fail where it uses that URI, so "
                        + "the copies are not fully separate; prefer the sandbox for "
                        + "those apps. Widgets, deep links, notification channels and "
                        + "accounts also belong to a package identity, so links may open "
                        + "either copy. Some services limit sessions or devices per "
                        + "account, and a clone counts as another installation. Many "
                        + "system apps depend on privileged permissions and cannot be "
                        + "cloned usefully; CloneForge marks these instead.");

        guideSection("Contributor credit policy",
                "CloneForge is created and owned by A.R.J. If you report a bug that is "
                        + "verified and fixed, you may opt in to be credited by name and GitHub "
                        + "profile as a development contributor in the project. Credit is never "
                        + "added without your consent and verification, and ownership remains "
                        + "with A.R.J.");

        guideSection("Support",
                "See the Support section for Pro information. To support A.R.J, tap the coffee icon — it opens the official donate page.");
    }

    // ---------------------------------------------------------------- support & settings

    private void buildSupport() {
        contentRoot.addView(Ui.title(this, "Support"));
        contentRoot.addView(Ui.body(this,
                "CloneForge is free to use, with its core cloning, sandbox and extraction "
                        + "features available to everyone."));

        contentRoot.addView(Ui.sectionTitle(this, "CloneForge Pro"));
        LinearLayout pro = Ui.card(this);
        pro.addView(Ui.body(this,
                "A Pro tier is planned to support continued development. The entitlement "
                        + "architecture (feature flags and license-key activation) "
                        + "is prepared in the app, but no Pro checkout is configured yet: there is no "
                        + "payment flow or purchase button in this build, and "
                        + "nothing here will ask you for money or keys. When Pro launches, the "
                        + "free version will remain genuinely useful."));
        contentRoot.addView(pro);

        contentRoot.addView(Ui.sectionTitle(this, "Sponsor"));
        LinearLayout sponsor = Ui.card(this);
        sponsor.addView(Ui.body(this,
                "To support A.R.J, tap the coffee icon — it opens the official donate page. Reporting verified bugs and sharing CloneForge with people "
                        + "who need a second copy of an app also helps."));
        contentRoot.addView(sponsor);

        contentRoot.addView(Ui.sectionTitle(this, "Project"));
        LinearLayout project = Ui.card(this);
        project.addView(Ui.kv(this, "Version", "1.0.2"));
        project.addView(Ui.kv(this, "Created by", "A.R.J"));
        contentRoot.addView(project);

        addSettingsControls();
    }

    private void buildSettings() {
        contentRoot.addView(Ui.title(this, "Settings"));
        addSettingsControls();
    }

    private void addSettingsControls() {
        contentRoot.addView(Ui.sectionTitle(this, "Settings"));
        LinearLayout card = Ui.card(this);
        card.addView(Ui.switchRow(this, "Reduced motion",
                "Turn off drawer and screen animations. The system animator duration "
                        + "scale is always respected as well.",
                prefs.getBoolean("reduced_motion", false),
                new Switch.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton b, boolean checked) {
                        prefs.edit().putBoolean("reduced_motion", checked).apply();
                        reducedMotionCache = null;
                    }
                }));
        card.addView(Ui.switchRow(this, "Show system apps by default",
                "The Apps list starts with the “All” filter instead of “User”.",
                prefs.getBoolean("show_system_default", false),
                new Switch.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton b, boolean checked) {
                        prefs.edit().putBoolean("show_system_default", checked).apply();
                        appFilter = checked ? 0 : 1;
                    }
                }));
        contentRoot.addView(card);

        LinearLayout data = Ui.card(this);
        data.addView(Ui.text(this, "Local data", 16f, Ui.TEXT, true));
        LinearLayout cacheRow = Ui.kv(this, "Cache", "…");
        data.addView(cacheRow);
        data.addView(Ui.kv(this, "Registry records", Ui.num(registry.entries().size())));
        fillStorageAsync(null, null, cacheRow);
        Button clearCache = Ui.button(this, "Clear cache", false);
        clearCache.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                // Atomic exclusive registration (F3): checking
                // buildRunning/extractRunning here was a race — this
                // clear runs later on the executor, and a build,
                // import or export started in between (import was not
                // checked at all) lost its cache files to the clear.
                // Jobs now register as cache users before touching the
                // cache and are rejected while a clear is registered.
                if (!beginCacheClear()) {
                    toast("Wait for the current build, import or export "
                            + "to finish before clearing the cache.");
                    return;
                }
                boolean submitted = submit(new Runnable() {
                    @Override public void run() {
                        try {
                            // Contents only, preserving the cache
                            // directory itself and any APK the open
                            // editor is using.
                            clearCacheContents();
                        } finally {
                            endCacheClear();
                        }
                        runUi(new Runnable() {
                            @Override public void run() {
                                toast("Cache cleared.");
                                if (!editorOpen && !detailOpen) showSection(section);
                            }
                        });
                    }
                });
                if (!submitted) {
                    endCacheClear();
                    toast("Cache could not be cleared. Try again.");
                }
            }
        });
        data.addView(clearCache);
        Button clearRegistry = Ui.dangerButton(this, "Clear registry…");
        clearRegistry.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                confirm("Clear the clone registry?",
                        "All clone records will be deleted. Installed clones are not "
                                + "uninstalled, and their encrypted signing keys are kept, so "
                                + "rebuilding the same clone package later can still update it.",
                        "Clear registry", new Runnable() {
                            @Override public void run() {
                                submit(new Runnable() {
                                    @Override public void run() {
                                        try {
                                            registry.clear();
                                            runUi(new Runnable() {
                                                @Override public void run() {
                                                    toast("Registry cleared.");
                                                    showSection(section);
                                                }
                                            });
                                        } catch (final Exception e) {
                                            runUi(new Runnable() {
                                                @Override public void run() {
                                                    toast("Could not clear registry: "
                                                            + safeMessage(e));
                                                }
                                            });
                                        }
                                    }
                                });
                            }
                        });
            }
        });
        data.addView(clearRegistry);
        contentRoot.addView(data);
    }

    // ---------------------------------------------------------------- activity results

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_UNINSTALL) {
            appsCache = null;
            installedPackages = null;
            registry.load();
            loadAppsAsync(true);
            if (!editorOpen && !detailOpen) showSection(section);
            return;
        }
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            if (requestCode == REQ_EXTRACT) pendingExtract = null;
            if (requestCode == REQ_PROVISION) {
                if (resultCode == RESULT_OK) {
                    toast("Sandbox setup finished. Open the badged CloneForge icon "
                            + "inside the sandbox.");
                    appsCache = null;
                    installedPackages = null;
                    sandboxProfileCountCache = -1;
                    loadAppsAsync(true);
                    showSection("Sandbox");
                }
            }
            return;
        }
        Uri uri = data.getData();
        if (requestCode == REQ_PICK_ICON) {
            handlePickedIcon(uri);
        } else if (requestCode == REQ_PICK_APK) {
            handlePickedApk(uri);
        } else if (requestCode == REQ_EXPORT_REGISTRY) {
            handleExportRegistry(uri);
        } else if (requestCode == REQ_IMPORT_REGISTRY) {
            handleImportRegistry(uri);
        } else if (requestCode == REQ_EXTRACT) {
            handleExtractDestination(uri);
        } else if (requestCode == REQ_PROVISION) {
            toast("Sandbox setup finished. Open the badged CloneForge icon inside the sandbox.");
            appsCache = null;
            installedPackages = null;
            sandboxProfileCountCache = -1;
            loadAppsAsync(true);
            showSection("Sandbox");
        }
    }
}
