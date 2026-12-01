package br.com.ebees.sentomaru.protect.gradle;

import groovy.json.JsonSlurper;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * G-03h, the whole contract in one place (G-03h spec): check the request, verify the CLI distribution with
 * tools/devsecops/verify_cli.py, run the verified launcher, and accept the result only if the report and the artifact agree.
 * Anything that is not clearly a success is a {@link ProtectRefusal}: there is no "warn and continue" path.
 */
public final class ProtectPipeline {
    static final Pattern VERSION = Pattern.compile("[0-9]+\\.[0-9]+\\.[0-9]+(?:-[0-9A-Za-z.]+)?");
    static final Pattern HEX64 = Pattern.compile("[0-9a-f]{64}");
    static final Pattern SLUG = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*");
    static final Pattern REF_OR_PATH = Pattern.compile("[A-Za-z0-9_./-]{1,200}");
    static final Set<String> SIGN_MODES = Set.of("none", "keystore", "openbao");
    /** Options the plugin owns. Letting a build script override them would let it point the CLI at another input or switch to the lab path. */
    static final Set<String> RESERVED = Set.of("--input", "--profile", "--out", "--sign", "--dry-run", "--report", "--json", "--lab-unregistered", "--version");

    private final ProcessRunner runner;

    public ProtectPipeline(ProcessRunner runner) {
        this.runner = runner;
    }

    public ProtectResult run(ProtectRequest r) {
        check(r);
        Path work = null;
        try {
            work = Files.createTempDirectory("sentomaru-protect-");
            File launcher = verifyAndUnpack(r, work);
            return protect(r, launcher, work);
        } catch (IOException e) {
            throw new ProtectRefusal("io-error", "a working file could not be read or written");
        } finally {
            if (work != null) deleteTree(work);
        }
    }

    // ---- 1. the request ---------------------------------------------------------------------------------------------

    static void check(ProtectRequest r) {
        need(r.cliVersion != null && VERSION.matcher(r.cliVersion).matches(), "cliVersion must be an exact version such as 0.6.2");
        need(r.releaseKeySha256 != null && HEX64.matcher(r.releaseKeySha256).matches(), "releaseKeySha256 must be 64 lowercase hex characters, obtained through a channel other than the one serving the files");
        need(r.cosignSha256 != null && HEX64.matcher(r.cosignSha256).matches(), "cosignSha256 must be 64 lowercase hex characters");
        need(r.expectRepository != null && SLUG.matcher(r.expectRepository).matches(), "expectRepository must be owner/name");
        need(r.expectRef != null && REF_OR_PATH.matcher(r.expectRef).matches(), "expectRef has an unexpected form");
        need(r.expectWorkflowPath != null && REF_OR_PATH.matcher(r.expectWorkflowPath).matches(), "expectWorkflowPath has an unexpected form");
        need(r.python != null && !r.python.isBlank() && r.python.indexOf('\0') < 0, "python must name an executable");
        need(r.timeoutMinutes >= 1 && r.timeoutMinutes <= 240, "timeoutMinutes must be 1 to 240");
        needDir(r.distribution, "distribution");
        needFile(r.releaseKey, "releaseKey");
        needFile(r.cosign, "cosign");
        needFile(r.verifier, "verifier");
        needFile(r.profile, "profile");
        need(r.outputDir != null, "outputDir is missing");
        if (r.inputArtifact == null || !r.inputArtifact.isFile()) {
            throw new ProtectRefusal("input-missing", "the " + r.variant + " bundle was not found; run the bundle task first");
        }
        String name = r.inputArtifact.getName().toLowerCase(Locale.ROOT);
        need(name.endsWith(".aab") || name.endsWith(".apk"), "the input must be an .aab or an .apk");
        if (r.dryRun) {
            need(r.sign.isEmpty() || SIGN_MODES.contains(r.sign), "sign must be none, keystore or openbao");
        } else {
            need(SIGN_MODES.contains(r.sign), "sign is required for a real run: none, keystore or openbao (an unsigned bundle is a choice, not a default)");
        }
        for (String arg : r.extraArgs) {
            need(arg != null && !arg.isEmpty() && arg.indexOf('\0') < 0 && arg.indexOf('\n') < 0, "extraArgs has an empty or malformed entry");
            String flag = arg.contains("=") ? arg.substring(0, arg.indexOf('=')) : arg;
            need(!RESERVED.contains(flag), "extraArgs may not set " + flag + ": the plugin owns it");
        }
    }

    private static void need(boolean ok, String detail) {
        if (!ok) throw new ProtectRefusal("plugin-config-invalid", detail);
    }

    private static void needFile(File f, String name) {
        need(f != null && f.isFile(), name + " is missing or is not a file");
    }

    private static void needDir(File f, String name) {
        need(f != null && f.isDirectory(), name + " is missing or is not a directory");
    }

    // ---- 2. verify, then unpack ------------------------------------------------------------------------------------

    private File verifyAndUnpack(ProtectRequest r, Path work) throws IOException {
        File dest = work.resolve("cli").toFile();
        File out = work.resolve("verify.out").toFile();
        File err = work.resolve("verify.err").toFile();
        List<String> cmd = new ArrayList<>(List.of(r.python, r.verifier.getPath(),
            "--dist", r.distribution.getPath(), "--version", r.cliVersion,
            "--key", r.releaseKey.getPath(), "--key-sha256", r.releaseKeySha256,
            "--cosign", r.cosign.getPath(), "--cosign-sha256", r.cosignSha256, "--dest", dest.getPath(),
            "--expect-repository", r.expectRepository, "--expect-ref", r.expectRef, "--expect-workflow-path", r.expectWorkflowPath));
        int code = runner.run(cmd, out, err, r.timeoutMinutes);
        if (code != 0) {
            throw new ProtectRefusal("cli-distribution-not-verified", sanitize(lastLine(err)));
        }
        String printed = lastLine(out);
        File launcher = printed.isEmpty() ? null : new File(printed);
        if (launcher == null || !launcher.isFile() || !launcher.canExecute()
            || !launcher.getCanonicalFile().toPath().startsWith(dest.getCanonicalFile().toPath())) {
            throw new ProtectRefusal("launcher-invalid", "the verifier did not print an executable inside the directory it unpacked");
        }
        return launcher;
    }

    // ---- 3. protect, then check what came back ---------------------------------------------------------------------

    private ProtectResult protect(ProtectRequest r, File launcher, Path work) throws IOException {
        File outDir = r.outputDir;
        if (outDir.exists()) deleteTree(outDir.toPath());
        Files.createDirectories(outDir.toPath());
        List<String> cmd = new ArrayList<>(List.of(launcher.getPath(), "protect",
            "--input", r.inputArtifact.getPath(), "--profile", r.profile.getPath(), "--out", outDir.getPath()));
        if (r.dryRun) cmd.add("--dry-run");
        if (!r.sign.isEmpty()) {
            cmd.add("--sign");
            cmd.add(r.sign);
        }
        cmd.addAll(r.extraArgs);
        int code = runner.run(cmd, work.resolve("protect.out").toFile(), work.resolve("protect.err").toFile(), r.timeoutMinutes);
        File report = new File(outDir, "report.json");
        Map<?, ?> json = report.isFile() ? readReport(report) : null;
        if (code != 0) {
            throw new ProtectRefusal("cli-failed", "sentomaru protect exited " + code + firstErrorCode(json) + (json == null ? " (no report was written)" : " (see " + report.getPath() + ")"));
        }
        if (json == null) throw new ProtectRefusal("report-invalid", "the CLI exited 0 but wrote no report.json");
        if (!(json.get("errors") instanceof List) || !((List<?>) json.get("errors")).isEmpty()) {
            throw new ProtectRefusal("report-invalid", "the CLI exited 0 but the report lists errors or has no errors list");
        }
        if (!Boolean.valueOf(r.dryRun).equals(json.get("dryRun"))) {
            throw new ProtectRefusal("report-invalid", "the report's dryRun does not match the run");
        }
        if (r.dryRun) return new ProtectResult(report, null, null);

        Object output = json.get("output");
        Object claimed = output instanceof Map ? ((Map<?, ?>) output).get("sha256") : null;
        if (!(claimed instanceof String) || !HEX64.matcher((String) claimed).matches()) {
            throw new ProtectRefusal("report-invalid", "the report has no output.sha256");
        }
        File[] produced = outDir.listFiles((d, n) -> n.endsWith(".protected.aab") || n.endsWith(".protected.apk"));
        if (produced == null || produced.length != 1) {
            throw new ProtectRefusal("output-mismatch", "expected exactly one *.protected.aab or *.protected.apk in the output directory");
        }
        String actual = sha256(produced[0]);
        if (!actual.equals(claimed)) {
            throw new ProtectRefusal("output-mismatch", "the protected artifact's SHA-256 is not the one in report.json");
        }
        return new ProtectResult(report, produced[0], actual);
    }

    private static Map<?, ?> readReport(File report) {
        try {
            Object parsed = new JsonSlurper().parse(report, StandardCharsets.UTF_8.name());
            return parsed instanceof Map ? (Map<?, ?>) parsed : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** {@code " (control-failed)"} for the first error code of the report, or the empty string. Codes are the CLI's closed tokens; anything else is dropped. */
    private static String firstErrorCode(Map<?, ?> json) {
        if (json == null || !(json.get("errors") instanceof List) || ((List<?>) json.get("errors")).isEmpty()) return "";
        Object first = ((List<?>) json.get("errors")).get(0);
        Object code = first instanceof Map ? ((Map<?, ?>) first).get("code") : null;
        return code instanceof String && ((String) code).matches("[a-z0-9-]{1,64}") ? " (" + code + ")" : "";
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------

    static String sha256(File f) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (java.io.InputStream in = Files.newInputStream(f.toPath())) {
                byte[] buf = new byte[1 << 16];
                for (int n; (n = in.read(buf)) > 0; ) md.update(buf, 0, n);
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String lastLine(File f) throws IOException {
        if (!f.isFile()) return "";
        String last = "";
        for (String line : Files.readAllLines(f.toPath(), StandardCharsets.UTF_8)) {
            if (!line.isBlank()) last = line.trim();
        }
        return last;
    }

    /** The verifier's closed reason vocabulary is lowercase letters, digits, colon, dash and space (the Action keeps the same set). */
    static String sanitize(String reason) {
        String kept = reason.replaceAll("[^a-z0-9: -]", "");
        return kept.isEmpty() ? "no reason given" : kept.substring(0, Math.min(200, kept.length()));
    }

    private static void deleteTree(Path root) {
        if (!Files.exists(root)) return;
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
            // best effort: a leftover temporary directory never changes the verdict
        }
    }
}
