package br.com.ebees.sentomaru.protect.gradle;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** G-03h acceptance criteria C3 to C13 (G-03h spec, "Critérios de aceite"). Real processes (sh scripts); nothing needs the network. */
public class ProtectPipelineTest {
    @Rule public TemporaryFolder tmp = new TemporaryFolder();
    private Fixture fx;

    @Before
    public void setUp() throws IOException {
        Assume.assumeTrue("POSIX shell needed", new File("/bin/sh").canExecute());
        fx = new Fixture(tmp.newFolder());
    }

    private ProtectRefusal refused() {
        try {
            new ProtectPipeline(new SystemProcessRunner()).run(fx.request);
        } catch (ProtectRefusal r) {
            return r;
        }
        fail("expected a refusal");
        return null;
    }

    // ---- the path that works ----------------------------------------------------------------------------------------

    @Test public void protectsAndReturnsTheArtifactWhoseDigestTheReportStates() {
        ProtectResult result = new ProtectPipeline(new SystemProcessRunner()).run(fx.request);
        assertTrue(result.report.isFile());
        assertEquals("app.protected.aab", result.protectedArtifact.getName());
        assertEquals(Fixture.sha256Of("PROTECTED"), result.protectedSha256);
    }

    @Test public void dryRunNeedsNoArtifactAndNoSigningChoice() throws IOException {
        fx.request.dryRun = true;
        fx.request.sign = "";
        fx.verifier(Fixture.launcher("", "", "[]", true, 0, true, false));
        ProtectResult result = new ProtectPipeline(new SystemProcessRunner()).run(fx.request);
        assertEquals(null, result.protectedArtifact);
    }

    // ---- 1. CLI signature and pins (fail closed) -------------------------------------------------------------------

    @Test public void aFailingVerifierStopsBeforeTheLauncherAndKeepsOnlyTheClosedReasonVocabulary() throws IOException {
        File marker = new File(tmp.getRoot(), "ran");
        fx.verifierRaw("echo 'cli-invalid: artifact-not-in-statement; $(rm -rf /) \"quoted\"' >&2\nexit 1\n");
        ProtectRefusal r = refused();
        assertEquals("cli-distribution-not-verified", r.code());
        assertTrue(r.getMessage(), r.getMessage().endsWith("cli-invalid: artifact-not-in-statement rm -rf  quoted".replaceAll("[^a-z0-9: -]", "")));
        assertFalse(marker.exists());
        assertFalse("no output directory is created when the CLI is not verified", fx.request.outputDir.exists());
    }

    @Test public void theVerifierGetsTheExactPinsAndExpectationsOnItsCommandLine() throws IOException {
        List<List<String>> seen = new ArrayList<>();
        ProcessRunner spy = (cmd, out, err, minutes) -> {
            seen.add(new ArrayList<>(cmd));
            return new SystemProcessRunner().run(cmd, out, err, minutes);
        };
        new ProtectPipeline(spy).run(fx.request);
        List<String> verify = seen.get(0);
        assertEquals("/bin/sh", verify.get(0));
        for (String pair : new String[] {"--version 0.6.2", "--key-sha256 " + "a".repeat(64), "--cosign-sha256 " + "b".repeat(64),
            "--expect-repository e-bees-dev/Sentomaru", "--expect-ref refs/heads/main", "--expect-workflow-path .github/workflows/cli-release.yml"}) {
            String[] kv = pair.split(" ");
            assertEquals(pair, kv[1], verify.get(verify.indexOf(kv[0]) + 1));
        }
        List<String> protect = seen.get(1);
        assertEquals("protect", protect.get(1));
        assertEquals(fx.request.inputArtifact.getPath(), protect.get(protect.indexOf("--input") + 1));
        assertEquals("none", protect.get(protect.indexOf("--sign") + 1));
        assertFalse(protect.contains("--dry-run"));
    }

    @Test public void aLauncherOutsideTheUnpackedDirectoryIsRefused() throws IOException {
        File outside = fx.write("evil", "#!/bin/sh\ntouch " + tmp.getRoot() + "/pwned\n");
        assertTrue(outside.setExecutable(true));
        fx.verifierRaw("echo '" + outside.getPath() + "'\n");
        assertEquals("launcher-invalid", refused().code());
        assertFalse(new File(tmp.getRoot(), "pwned").exists());
    }

    @Test public void aVerifierThatPrintsNothingIsRefused() throws IOException {
        fx.verifierRaw("exit 0\n");
        assertEquals("launcher-invalid", refused().code());
    }

    // ---- 2. the CLI result ------------------------------------------------------------------------------------------

    @Test public void aCliFailureFailsTheRunAndNamesTheClisErrorCode() throws IOException {
        fx.verifier(Fixture.launcher("PARTIAL", "", "[{\"code\":\"control-failed\",\"detail\":\"x\"}]", false, 6, true, false));
        ProtectRefusal r = refused();
        assertEquals("cli-failed", r.code());
        assertTrue(r.getMessage(), r.getMessage().contains("exited 6 (control-failed)"));
    }

    @Test public void aRegistrationFailureIsAFailureEvenIfTheArtifactIsThere() throws IOException {
        fx.verifier(Fixture.launcher("PROTECTED", Fixture.sha256Of("PROTECTED"), "[{\"code\":\"registry-unavailable\"}]", false, 8, true, true));
        ProtectRefusal r = refused();
        assertEquals("cli-failed", r.code());
        assertTrue(r.getMessage().contains("exited 8 (registry-unavailable)"));
    }

    @Test public void exitZeroWithoutAReportIsRefused() throws IOException {
        fx.verifier(Fixture.launcher("PROTECTED", "", "[]", false, 0, false, true));
        assertEquals("report-invalid", refused().code());
    }

    @Test public void exitZeroWithErrorsInTheReportIsRefused() throws IOException {
        fx.verifier(Fixture.launcher("PROTECTED", Fixture.sha256Of("PROTECTED"), "[{\"code\":\"sign-failed\"}]", false, 0, true, true));
        assertEquals("report-invalid", refused().code());
    }

    @Test public void aReportThatIsNotJsonObjectIsRefused() throws IOException {
        fx.verifier("out=''\nwhile [ $# -gt 0 ]; do if [ \"$1\" = --out ]; then out=\"$2\"; fi; shift; done\necho '[1,2' > \"$out/report.json\"\nexit 0\n");
        assertEquals("report-invalid", refused().code());
    }

    @Test public void aReportOfADryRunWhenARealRunWasAskedIsRefused() throws IOException {
        fx.verifier(Fixture.launcher("PROTECTED", Fixture.sha256Of("PROTECTED"), "[]", true, 0, true, true));
        assertEquals("report-invalid", refused().code());
    }

    @Test public void anArtifactWhoseDigestIsNotTheReportsIsRefused() throws IOException {
        fx.verifier(Fixture.launcher("TAMPERED", Fixture.sha256Of("PROTECTED"), "[]", false, 0, true, true));
        assertEquals("output-mismatch", refused().code());
    }

    @Test public void noArtifactAtAllIsRefused() throws IOException {
        fx.verifier(Fixture.launcher("", Fixture.sha256Of("PROTECTED"), "[]", false, 0, true, false));
        assertEquals("output-mismatch", refused().code());
    }

    @Test public void aStaleReportAndArtifactFromAnEarlierRunAreNeverReadAsThisRuns() throws IOException {
        assertTrue(fx.request.outputDir.mkdirs());
        Files.write(new File(fx.request.outputDir, "report.json").toPath(), ("{\"dryRun\":false,\"errors\":[],\"output\":{\"sha256\":\"" + Fixture.sha256Of("OLD") + "\"}}").getBytes());
        Files.write(new File(fx.request.outputDir, "app.protected.aab").toPath(), "OLD".getBytes());
        fx.verifier("exit 0\n"); // the CLI "succeeds" and writes nothing
        assertEquals("report-invalid", refused().code());
    }

    // ---- 3. the plugin's own configuration --------------------------------------------------------------------------

    @Test public void refusesAnUnpinnedOrMalformedConfiguration() {
        String[][] bad = {{"cliVersion", "latest"}, {"cliVersion", "0.6"}, {"releaseKeySha256", "ABC"}, {"releaseKeySha256", "A".repeat(64)}, {"cosignSha256", ""}};
        for (String[] b : bad) {
            Fixtures.reset(this);
            switch (b[0]) {
                case "cliVersion": fx.request.cliVersion = b[1]; break;
                case "releaseKeySha256": fx.request.releaseKeySha256 = b[1]; break;
                default: fx.request.cosignSha256 = b[1]; break;
            }
            assertEquals(b[0] + "=" + b[1], "plugin-config-invalid", refused().code());
        }
    }

    @Test public void aRealRunNeedsAnExplicitSigningChoice() {
        fx.request.sign = "";
        ProtectRefusal r = refused();
        assertEquals("plugin-config-invalid", r.code());
        assertTrue(r.getMessage().contains("sign is required"));
        fx.request.sign = "maybe";
        assertEquals("plugin-config-invalid", refused().code());
    }

    @Test public void theBuildScriptCannotOverrideWhatThePluginOwns() {
        for (String flag : new String[] {"--input", "--profile", "--out", "--sign", "--dry-run", "--report", "--json", "--lab-unregistered", "--sign=none", "--input=/etc/passwd"}) {
            fx.request.extraArgs = List.of(flag);
            assertEquals(flag, "plugin-config-invalid", refused().code());
        }
        fx.request.extraArgs = List.of("--keystore", "/k.jks", "--key-alias", "release");
        new ProtectPipeline(new SystemProcessRunner()).run(fx.request);
    }

    @Test public void aMissingBundleOrFileIsRefusedWithoutRunningAnything() {
        assertTrue(fx.request.inputArtifact.delete());
        assertEquals("input-missing", refused().code());
    }

    @Test public void aMissingVerifierIsRefused() {
        assertTrue(fx.request.verifier.delete());
        assertEquals("plugin-config-invalid", refused().code());
    }

    @Test public void theTemporaryUnpackedCliIsRemovedAfterTheRun() throws IOException {
        List<File> launchers = new ArrayList<>();
        ProcessRunner spy = (cmd, out, err, minutes) -> {
            if (cmd.get(0).endsWith("sentomaru")) launchers.add(new File(cmd.get(0)));
            return new SystemProcessRunner().run(cmd, out, err, minutes);
        };
        new ProtectPipeline(spy).run(fx.request);
        assertEquals(1, launchers.size());
        assertNotNull(launchers.get(0));
        assertFalse(launchers.get(0).exists());
    }

    /** Rebuilds the fixture between the iterations of a loop. */
    private static final class Fixtures {
        static void reset(ProtectPipelineTest t) {
            try {
                t.fx = new Fixture(t.tmp.newFolder());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
    }
}
