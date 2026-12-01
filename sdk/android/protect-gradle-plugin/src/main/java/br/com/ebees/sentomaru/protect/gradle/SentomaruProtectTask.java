package br.com.ebees.sentomaru.protect.gradle;

import java.util.List;
import org.gradle.api.DefaultTask;
import org.gradle.api.GradleException;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.ListProperty;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.InputDirectory;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.Optional;
import org.gradle.api.tasks.OutputDirectory;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.api.tasks.TaskAction;

/** Runs {@link ProtectPipeline} for one variant. Never up to date: a run registers a build with the API, and the pins are re-checked every time. */
public abstract class SentomaruProtectTask extends DefaultTask {
    public SentomaruProtectTask() {
        getOutputs().upToDateWhen(t -> false);
    }

    @Input public abstract Property<String> getVariant();
    @Input public abstract Property<String> getCliVersion();
    @Input public abstract Property<String> getReleaseKeySha256();
    @Input public abstract Property<String> getCosignSha256();
    @Input public abstract Property<String> getPython();
    @Input public abstract Property<String> getExpectRepository();
    @Input public abstract Property<String> getExpectRef();
    @Input public abstract Property<String> getExpectWorkflowPath();
    @Input @Optional public abstract Property<String> getSign();
    @Input public abstract ListProperty<String> getExtraArgs();
    @Input public abstract Property<Boolean> getDryRun();
    @Input public abstract Property<Long> getTimeoutMinutes();

    @InputDirectory @PathSensitive(PathSensitivity.ABSOLUTE) public abstract DirectoryProperty getDistribution();
    @InputFile @PathSensitive(PathSensitivity.ABSOLUTE) public abstract RegularFileProperty getReleaseKey();
    @InputFile @PathSensitive(PathSensitivity.ABSOLUTE) public abstract RegularFileProperty getCosign();
    @InputFile @PathSensitive(PathSensitivity.ABSOLUTE) public abstract RegularFileProperty getVerifier();
    @InputFile @PathSensitive(PathSensitivity.ABSOLUTE) public abstract RegularFileProperty getProfile();
    @InputFile @PathSensitive(PathSensitivity.ABSOLUTE) public abstract RegularFileProperty getInputArtifact();

    /** {@code <out>/report.json} and the protected artifact. */
    @OutputDirectory public abstract DirectoryProperty getOutputDir();

    @TaskAction
    public void protect() {
        ProtectRequest r = new ProtectRequest();
        r.variant = getVariant().get();
        r.cliVersion = getCliVersion().getOrNull();
        r.distribution = getDistribution().getAsFile().getOrNull();
        r.releaseKey = getReleaseKey().getAsFile().getOrNull();
        r.releaseKeySha256 = getReleaseKeySha256().getOrNull();
        r.cosign = getCosign().getAsFile().getOrNull();
        r.cosignSha256 = getCosignSha256().getOrNull();
        r.verifier = getVerifier().getAsFile().getOrNull();
        r.python = getPython().get();
        r.expectRepository = getExpectRepository().get();
        r.expectRef = getExpectRef().get();
        r.expectWorkflowPath = getExpectWorkflowPath().get();
        r.inputArtifact = getInputArtifact().getAsFile().getOrNull();
        r.profile = getProfile().getAsFile().getOrNull();
        r.outputDir = getOutputDir().getAsFile().get();
        r.sign = getSign().getOrElse("");
        List<String> extra = getExtraArgs().get();
        r.extraArgs = extra;
        r.dryRun = getDryRun().get();
        r.timeoutMinutes = getTimeoutMinutes().get();
        try {
            ProtectResult result = new ProtectPipeline(new SystemProcessRunner()).run(r);
            getLogger().lifecycle("sentomaru protect ({}): report {}{}", r.variant, result.report,
                result.protectedArtifact == null ? " (dry run, no artifact)" : ", artifact " + result.protectedArtifact + " sha256 " + result.protectedSha256);
        } catch (ProtectRefusal refusal) {
            throw new GradleException("sentomaru-protect-refused: " + refusal.getMessage(), refusal);
        }
    }
}
