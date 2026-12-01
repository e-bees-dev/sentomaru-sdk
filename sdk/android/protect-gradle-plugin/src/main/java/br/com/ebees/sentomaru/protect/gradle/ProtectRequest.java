package br.com.ebees.sentomaru.protect.gradle;

import java.io.File;
import java.util.List;

/** Everything one protect run needs, already resolved to plain values. Validation is {@link ProtectPipeline}'s, not the builder's. */
public final class ProtectRequest {
    public String variant = "release";
    public String cliVersion;
    public File distribution;
    public File releaseKey;
    public String releaseKeySha256;
    public File cosign;
    public String cosignSha256;
    public File verifier;
    public String python = "python3";
    public String expectRepository = "e-bees-dev/Sentomaru";
    public String expectRef = "refs/heads/main";
    public String expectWorkflowPath = ".github/workflows/cli-release.yml";
    public File inputArtifact;
    public File profile;
    public File outputDir;
    /** none | keystore | openbao; empty only with {@code dryRun}. */
    public String sign = "";
    public List<String> extraArgs = List.of();
    public boolean dryRun;
    public long timeoutMinutes = 30;
}
