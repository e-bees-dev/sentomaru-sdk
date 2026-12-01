package br.com.ebees.sentomaru.protect.gradle;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import org.gradle.testkit.runner.BuildResult;
import org.gradle.testkit.runner.GradleRunner;
import org.gradle.testkit.runner.TaskOutcome;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** The plugin applied to a real (tiny) Gradle project, with the Gradle that runs this build and no network. Criteria C1, C2, C9, C11. */
public class SentomaruProtectPluginFunctionalTest {
    @Rule public TemporaryFolder tmp = new TemporaryFolder();
    private File project;
    private Fixture fx;

    @Before
    public void setUp() throws IOException {
        Assume.assumeTrue("POSIX shell needed", new File("/bin/sh").canExecute());
        project = tmp.newFolder("project");
        fx = new Fixture(tmp.newFolder("fixture"));
        write("settings.gradle", "rootProject.name = 'app'\n");
    }

    private void write(String name, String text) throws IOException {
        Files.write(new File(project, name).toPath(), text.getBytes(StandardCharsets.UTF_8));
    }

    private void buildScript(String bundleBody) throws IOException {
        write("build.gradle",
            "plugins { id 'br.com.ebees.sentomaru.protect' }\n"
                + "def bundleOut = layout.buildDirectory.file('outputs/bundle/release/app-release.aab')\n" // read at configuration time: the configuration cache refuses `file()` inside doLast
                + "tasks.register('bundleRelease') { def out = bundleOut; doLast { def f = out.get().asFile; f.parentFile.mkdirs(); f.text = '" + bundleBody + "' } }\n"
                + "tasks.register('assemble') { }\n"
                + "sentomaruProtect {\n"
                + "  cliVersion = '0.6.2'\n"
                + "  distribution = file('" + fx.request.distribution + "')\n"
                + "  releaseKey = file('" + fx.request.releaseKey + "')\n"
                + "  releaseKeySha256 = '" + "a".repeat(64) + "'\n"
                + "  cosign = file('" + fx.request.cosign + "')\n"
                + "  cosignSha256 = '" + "b".repeat(64) + "'\n"
                + "  verifier = file('" + fx.request.verifier + "')\n"
                + "  python = '/bin/sh'\n"
                + "  profile = file('" + fx.request.profile + "')\n"
                + "  sign = 'none'\n"
                + "}\n");
    }

    private GradleRunner runner(String... args) {
        return GradleRunner.create().withProjectDir(project).withPluginClasspath().withArguments(args);
    }

    @Test public void withTheFlagOffNoTaskIsRegisteredAndTheBuildIsUntouched() throws IOException {
        buildScript("B");
        BuildResult result = runner("tasks", "--all", "-q").build();
        assertFalse(result.getOutput(), result.getOutput().contains("sentomaruProtect"));
        BuildResult assemble = runner("assemble", "-q").build();
        assertEquals(TaskOutcome.UP_TO_DATE, assemble.task(":assemble") == null ? TaskOutcome.UP_TO_DATE : assemble.task(":assemble").getOutcome());
    }

    @Test public void withTheFlagOnTheTaskRunsAfterTheBundleAndProducesTheProtectedArtifact() throws IOException {
        buildScript("B");
        BuildResult result = runner("sentomaruProtectRelease", "-Psentomaru.protect.enabled=true").build();
        assertEquals(TaskOutcome.SUCCESS, result.task(":bundleRelease").getOutcome());
        assertEquals(TaskOutcome.SUCCESS, result.task(":sentomaruProtectRelease").getOutcome());
        File out = new File(project, "build/sentomaru/release");
        assertTrue(new File(out, "report.json").isFile());
        assertTrue(new File(out, "app.protected.aab").isFile());
    }

    @Test public void theBundleTasksAndAssembleDoNotRunTheProtectTask() throws IOException {
        buildScript("B");
        BuildResult result = runner("bundleRelease", "assemble", "-Psentomaru.protect.enabled=true").build();
        assertNotNull(result.task(":bundleRelease"));
        assertEquals(null, result.task(":sentomaruProtectRelease"));
    }

    @Test public void aVerifierFailureFailsTheBuildAndTheOutputHasNoArtifact() throws IOException {
        fx.verifierRaw("echo 'cli-invalid: signature-mismatch' >&2\nexit 1\n");
        buildScript("B");
        BuildResult result = runner("sentomaruProtectRelease", "-Psentomaru.protect.enabled=true").buildAndFail();
        assertTrue(result.getOutput(), result.getOutput().contains("sentomaru-protect-refused: cli-distribution-not-verified: cli-invalid: signature-mismatch"));
        assertFalse(new File(project, "build/sentomaru/release/app.protected.aab").exists());
    }

    @Test public void theTaskRunsWithTheConfigurationCacheOnAndTheSecondRunReusesIt() throws IOException {
        buildScript("B");
        BuildResult first = runner("sentomaruProtectRelease", "-Psentomaru.protect.enabled=true", "--configuration-cache").build();
        assertEquals(TaskOutcome.SUCCESS, first.task(":sentomaruProtectRelease").getOutcome());
        BuildResult second = runner("sentomaruProtectRelease", "-Psentomaru.protect.enabled=true", "--configuration-cache").build();
        assertTrue(second.getOutput(), second.getOutput().contains("Reusing configuration cache"));
        assertEquals(TaskOutcome.SUCCESS, second.task(":sentomaruProtectRelease").getOutcome()); // still never up to date
        assertTrue(new File(project, "build/sentomaru/release/app.protected.aab").isFile());
    }

    @Test public void theTaskIsNeverUpToDateBecauseEachRunRegistersABuild() throws IOException {
        buildScript("B");
        runner("sentomaruProtectRelease", "-Psentomaru.protect.enabled=true").build();
        BuildResult again = runner("sentomaruProtectRelease", "-Psentomaru.protect.enabled=true").build();
        assertEquals(TaskOutcome.SUCCESS, again.task(":sentomaruProtectRelease").getOutcome());
    }

    @Test public void aMalformedVariantNameIsRefusedAtConfiguration() throws IOException {
        buildScript("B");
        write("build.gradle", new String(Files.readAllBytes(new File(project, "build.gradle").toPath()), StandardCharsets.UTF_8) + "sentomaruProtect.variants = ['Re lease']\n");
        BuildResult result = runner("tasks", "-Psentomaru.protect.enabled=true").buildAndFail();
        assertTrue(result.getOutput(), result.getOutput().contains("plugin-config-invalid"));
    }
}
