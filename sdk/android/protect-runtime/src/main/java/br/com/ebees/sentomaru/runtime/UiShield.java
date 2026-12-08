package br.com.ebees.sentomaru.runtime;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.ContextWrapper;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.WindowManager;
import android.view.inspector.WindowInspector;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * G-10 (`ui-shield`): installs the screen shield the CLI configured, from {@link InitProvider}. It rides on the activity
 * lifecycle instead of rewriting each target's {@code onCreate}: the flags are set in {@code onActivityStarted}, before the
 * first frame, on the screens the profile lists (or on all of them under {@code all_activities}). The calls are the public
 * ones: {@code FLAG_SECURE}, {@code Activity.setRecentsScreenshotEnabled(false)} (API 33), {@code Window.setHideOverlayWindows}
 * (API 31, permission {@code HIDE_OVERLAY_WINDOWS}, which the CLI declares when the profile asks), {@code
 * View.setFilterTouchesWhenObscured} and {@code View.setAccessibilityDataSensitive} (API 34). It changes how the app
 * behaves: a protected screen cannot be captured, its recents thumbnail is blank, and a service that reads the screen sees
 * it marked sensitive. It does not stop an external camera, a hook, or a memory read.
 * <p>
 * G10-1: a {@code Dialog}, {@code DialogFragment} or bottom sheet opens a window of its own that does not carry the screen's
 * flags. From API 29, when a marked screen loses focus (which is what a focusable dialog does when it appears), the shield
 * lists the process's window roots ({@code WindowInspector}) and, for each one whose context is that screen, adds
 * {@code FLAG_SECURE}, filters obscured touches and (API 34) marks it sensitive. Limits: a window that never takes focus (a
 * plain {@code PopupWindow}) is not seen; the dialog's first frame is drawn before the flags arrive; overlays are not hidden
 * for the dialog window itself (no public call); below API 29 nothing changes and the app must set the flags itself
 * ({@code ScreenShield.protect} of the SDK's signals module, or {@code FLAG_SECURE} by hand).
 */
final class UiShield {
    /** Provider meta-data written by the CLI; no resources are used (the contract forbids res/). */
    static final String MODE_KEY = "br.com.ebees.sentomaru.runtime.UI_SHIELD_MODE";
    static final String ACTIVITIES_KEY = "br.com.ebees.sentomaru.runtime.UI_SHIELD_ACTIVITIES";
    static final String HIDE_OVERLAY_KEY = "br.com.ebees.sentomaru.runtime.UI_SHIELD_HIDE_OVERLAY";

    private static boolean installed;
    /** Marked screens that already have the focus listener (G10-1); weak, so a destroyed screen is forgotten. */
    private static final Map<Activity, Boolean> WATCHED = Collections.synchronizedMap(new WeakHashMap<Activity, Boolean>());

    private UiShield() {}

    /** Installs once; a null policy (no meta-data, or a refused one) leaves every screen alone. Never throws. */
    static synchronized void install(Application application, final UiShieldPolicy policy) {
        if (installed || application == null || policy == null) return;
        installed = true;
        try {
            application.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                @Override public void onActivityStarted(final Activity activity) {
                    try {
                        policy.apply(activity.getClass().getName(), Build.VERSION.SDK_INT, new Android(activity, policy));
                        if (policy.marks(activity.getClass().getName())) watchSecondaryWindows(activity, policy);
                    } catch (Throwable ignored) {
                        // the app itself is never affected
                    }
                }

                @Override public void onActivityCreated(Activity activity, Bundle savedInstanceState) {}

                @Override public void onActivityResumed(Activity activity) {}

                @Override public void onActivityPaused(Activity activity) {}

                @Override public void onActivityStopped(Activity activity) {}

                @Override public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}

                @Override public void onActivityDestroyed(Activity activity) {}
            });
        } catch (Throwable ignored) {
            installed = false;
        }
    }

    /** G10-1: once per marked screen, re-scan its secondary windows each time it loses focus. Never throws. */
    private static void watchSecondaryWindows(final Activity activity, final UiShieldPolicy policy) {
        if (Build.VERSION.SDK_INT < UiShieldPolicy.SECONDARY_MIN_SDK || WATCHED.put(activity, Boolean.TRUE) != null) return;
        final View decor = activity.getWindow().getDecorView();
        decor.getViewTreeObserver().addOnWindowFocusChangeListener(new ViewTreeObserver.OnWindowFocusChangeListener() {
            @Override public void onWindowFocusChanged(boolean hasFocus) {
                if (hasFocus) return;
                decor.post(new Runnable() {
                    @Override public void run() {
                        shieldSecondaryWindows(activity, decor, policy);
                    }
                });
            }
        });
    }

    private static void shieldSecondaryWindows(Activity activity, View decor, UiShieldPolicy policy) {
        try {
            for (View root : WindowInspector.getGlobalWindowViews()) {
                if (root == decor || owner(root.getContext()) != activity) continue;
                ViewGroup.LayoutParams params = root.getLayoutParams();
                if (!(params instanceof WindowManager.LayoutParams)) continue;
                policy.applySecondary(Build.VERSION.SDK_INT, new Secondary(activity, root, (WindowManager.LayoutParams) params));
            }
        } catch (Throwable ignored) {
            // the app itself is never affected
        }
    }

    /** The Activity a window's context wraps, or null (a window of another screen, or of the application context). */
    private static Activity owner(Context context) {
        for (int depth = 0; context != null && depth < 16; depth++) {
            if (context instanceof Activity) return (Activity) context;
            if (!(context instanceof ContextWrapper)) return null;
            context = ((ContextWrapper) context).getBaseContext();
        }
        return null;
    }

    private static final class Secondary implements UiShieldPolicy.SecondarySteps {
        private final Activity activity;
        private final View root;
        private final WindowManager.LayoutParams params;

        Secondary(Activity activity, View root, WindowManager.LayoutParams params) {
            this.activity = activity;
            this.root = root;
            this.params = params;
        }

        @Override public void secureFlag() {
            if ((params.flags & WindowManager.LayoutParams.FLAG_SECURE) != 0) return;
            params.flags |= WindowManager.LayoutParams.FLAG_SECURE;
            activity.getWindowManager().updateViewLayout(root, params);
        }

        @Override public void filterObscuredTouches() {
            root.setFilterTouchesWhenObscured(true);
        }

        @Override public void accessibilityDataSensitive() {
            root.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);
        }
    }

    private static final class Android implements UiShieldPolicy.Steps {
        private final Activity activity;
        private final UiShieldPolicy policy;

        Android(Activity activity, UiShieldPolicy policy) {
            this.activity = activity;
            this.policy = policy;
        }

        @Override public void secureFlag() {
            activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }

        @Override public void recentsOff() {
            activity.setRecentsScreenshotEnabled(false);
        }

        @Override public void hideOverlay() {
            if (policy.hideOverlayWindows) activity.getWindow().setHideOverlayWindows(true);
        }

        @Override public void filterObscuredTouches() {
            activity.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
        }

        @Override public void accessibilityDataSensitive() {
            activity.getWindow().getDecorView().setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);
        }
    }
}
