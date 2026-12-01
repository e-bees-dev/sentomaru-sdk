package br.com.ebees.sentomaru.protect.gradle;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

/**
 * Test doubles that are real processes: the "python" is /bin/sh, the "verifier" is a shell script that unpacks a fake launcher, and the
 * launcher is a shell script. No network, no Python, no cosign, no CLI. POSIX only (the tests assume it).
 */
final class Fixture {
    final File dir;
    final ProtectRequest request = new ProtectRequest();

    Fixture(File dir) throws IOException {
        this.dir = dir;
        request.cliVersion = "0.6.2";
        request.python = "/bin/sh";
        request.releaseKeySha256 = "a".repeat(64);
        request.cosignSha256 = "b".repeat(64);
        request.distribution = mkdir("dist");
        request.releaseKey = write("key.pub", "KEY");
        request.cosign = write("cosign", "x");
        request.profile = write("profile.json", "{}");
        request.inputArtifact = write("app-release.aab", "BUNDLE");
        request.outputDir = new File(dir, "out");
        request.sign = "none";
        request.timeoutMinutes = 2;
        verifier(okLauncher());
    }

    File mkdir(String name) {
        File d = new File(dir, name);
        assert d.mkdirs();
        return d;
    }

    File write(String name, String text) throws IOException {
        File f = new File(dir, name);
        Files.write(f.toPath(), text.getBytes(StandardCharsets.UTF_8));
        return f;
    }

    /** A verifier that unpacks {@code launcherBody} under --dest and prints its path, like verify_cli.py. */
    void verifier(String launcherBody) throws IOException {
        request.verifier = write("verify_cli.sh",
            "dest=''\nwhile [ $# -gt 0 ]; do if [ \"$1\" = --dest ]; then dest=\"$2\"; fi; shift; done\n"
                + "mkdir -p \"$dest/sentomaru-protect/bin\"\n"
                + "cat > \"$dest/sentomaru-protect/bin/sentomaru\" <<'LAUNCHER'\n" + launcherBody + "\nLAUNCHER\n"
                + "chmod +x \"$dest/sentomaru-protect/bin/sentomaru\"\n"
                + "echo \"$dest/sentomaru-protect/bin/sentomaru\"\n");
    }

    void verifierRaw(String script) throws IOException {
        request.verifier = write("verify_cli.sh", script);
    }

    /** Launcher behaviour: write the report and the artifact like the CLI does, with the given exit code. */
    static String launcher(String artifactBody, String reportOutputSha, String errors, boolean dryRun, int exit, boolean writeReport, boolean writeArtifact) {
        return "out=''\nwhile [ $# -gt 0 ]; do if [ \"$1\" = --out ]; then out=\"$2\"; fi; shift; done\n"
            + (writeArtifact ? "printf '%s' '" + artifactBody + "' > \"$out/app.protected.aab\"\n" : "")
            + (writeReport ? "printf '{\"reportVersion\":\"1\",\"dryRun\":" + dryRun + ",\"output\":{\"sha256\":\"" + reportOutputSha + "\"},\"errors\":" + errors + "}' > \"$out/report.json\"\n" : "")
            + "exit " + exit + "\n";
    }

    static String sha256Of(String text) {
        try {
            File f = File.createTempFile("sha", ".bin");
            try {
                Files.write(f.toPath(), text.getBytes(StandardCharsets.UTF_8));
                return ProtectPipeline.sha256(f);
            } finally {
                f.delete();
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static String okLauncher() {
        return launcher("PROTECTED", sha256Of("PROTECTED"), "[]", false, 0, true, true);
    }

    List<String> lines(File f) throws IOException {
        return Files.readAllLines(f.toPath(), StandardCharsets.UTF_8);
    }
}
