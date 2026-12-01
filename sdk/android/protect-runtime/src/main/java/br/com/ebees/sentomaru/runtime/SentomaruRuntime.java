package br.com.ebees.sentomaru.runtime;

/**
 * State of the injected Sentomaru runtime in the app process (G-03b2). Set at most once by {@link InitProvider}, which
 * Android creates in the app's default process after {@code attachBaseContext} and before {@code Application.onCreate}.
 * Code instrumented later (G-03c) asks {@link #isInitialized()}: when it is false (another process, or a refused
 * configuration) a request on a profile route is not sent (fail closed, contract "Limites conhecidos").
 */
public final class SentomaruRuntime {
    /** Manifest meta-data key the CLI writes inside the provider element (no resources: the contract forbids res/). */
    public static final String ENROLLMENT_URL_KEY = "br.com.ebees.sentomaru.runtime.ENROLLMENT_URL";
    /** Provider meta-data key of the `device-signals` control: a comma-separated list of optional D-05 device signals. */
    public static final String DEVICE_SIGNALS_KEY = "br.com.ebees.sentomaru.runtime.DEVICE_SIGNALS";
    /** The optional device signals the profile may name (catalog 1.3.0, `SignalsCollector.raspDetectors()`), in catalog order. */
    static final String[] DEVICE_SIGNAL_IDS = {"debugger_attached", "app_debuggable", "dev_settings_enabled", "root_artifacts",
        "emulator_indicated", "hook_framework_java"};
    /** Runtime version, equal to the CLI's `cli.runtime.sdk` report field. */
    public static final String VERSION = "runtime-0.1.0";

    private static volatile String enrollmentUrl;
    private static volatile java.util.List<String> deviceSignals = java.util.Collections.emptyList();

    private SentomaruRuntime() {}

    /** Records an accepted URL (see {@link Bootstrap#decide}); null or a second call changes nothing. Never throws. */
    static synchronized void initialize(String acceptedUrl) {
        if (enrollmentUrl == null && Bootstrap.valid(acceptedUrl)) enrollmentUrl = acceptedUrl;
    }

    public static boolean isInitialized() {
        return enrollmentUrl != null;
    }

    /** The profile's enrollment URL, or null when the runtime was not initialized in this process. */
    public static String enrollmentUrl() {
        return enrollmentUrl;
    }

    /**
     * Parses the `device-signals` meta-data: the ids it names, in catalog order, or an empty list when the value is
     * missing, empty, repeats an id or names one outside the catalog (all-or-nothing: a partly valid list is not used).
     * Never throws.
     */
    static java.util.List<String> parseDeviceSignals(String value) {
        if (value == null || value.isEmpty() || value.length() > 512) return java.util.Collections.emptyList();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (String part : value.split(",", -1)) {
            boolean known = false;
            for (String id : DEVICE_SIGNAL_IDS) if (id.equals(part)) known = true;
            if (!known || !seen.add(part)) return java.util.Collections.emptyList();
        }
        java.util.List<String> ordered = new java.util.ArrayList<>();
        for (String id : DEVICE_SIGNAL_IDS) if (seen.contains(id)) ordered.add(id);
        return java.util.Collections.unmodifiableList(ordered);
    }

    /** Records the list once (null, empty or a second call changes nothing). Never throws. */
    static synchronized void initializeDeviceSignals(String value) {
        if (deviceSignals.isEmpty()) deviceSignals = parseDeviceSignals(value);
    }

    /**
     * The optional device signals the profile named, in catalog order (empty when the profile has no `device-signals`
     * section). This is configuration only: the runtime collects and sends nothing; the SDK, when the app links it,
     * reads the same meta-data and builds the collector.
     */
    public static java.util.List<String> deviceSignals() {
        return deviceSignals;
    }
}
