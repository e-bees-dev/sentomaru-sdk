package br.com.ebees.sentomaru.protect.gradle;

import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.ListProperty;
import org.gradle.api.provider.MapProperty;
import org.gradle.api.provider.Property;

/**
 * {@code sentomaruProtect { ... }}. Nothing has a default that weakens the check: the pins, the distribution and the profile
 * are the client's to give, and {@code enabled} is false unless the build asks for it.
 */
public abstract class SentomaruProtectExtension {
    /** Off by default. {@code -Psentomaru.protect.enabled=true} (or this property) registers the tasks; off registers none. */
    public abstract Property<Boolean> getEnabled();

    /** Build variants to protect, for example {@code ["release"]}. One task each: {@code sentomaruProtect<Variant>}. */
    public abstract ListProperty<String> getVariants();

    /** Exact CLI version (the signed versionName), for example {@code 0.6.2}. */
    public abstract Property<String> getCliVersion();

    /** Directory with sentomaru-protect-&lt;v&gt;.zip, SHA256SUMS, statement.json and signature.sigstore.json. Untrusted until the verifier passes. */
    public abstract DirectoryProperty getDistribution();

    public abstract RegularFileProperty getReleaseKey();

    /** SHA-256 of {@link #getReleaseKey()}, obtained through a channel other than the one serving the files. */
    public abstract Property<String> getReleaseKeySha256();

    public abstract RegularFileProperty getCosign();

    public abstract Property<String> getCosignSha256();

    /** tools/devsecops/verify_cli.py of the revision the client trusts. */
    public abstract RegularFileProperty getVerifier();

    /** Interpreter that runs the verifier. Default {@code python3}. */
    public abstract Property<String> getPython();

    public abstract Property<String> getExpectRepository();

    public abstract Property<String> getExpectRef();

    public abstract Property<String> getExpectWorkflowPath();

    /** The protect-profile v1 file. */
    public abstract RegularFileProperty getProfile();

    /** none | keystore | openbao. Required for a real run. */
    public abstract Property<String> getSign();

    /** More CLI options (signing options: --keystore, --key-alias, --openbao-*). Secrets come from the environment, not from here. */
    public abstract ListProperty<String> getExtraArgs();

    /** The bundle to protect, per variant, when it is not {@code build/outputs/bundle/<variant>/<project>-<variant>.aab} (flavors). */
    public abstract MapProperty<String, org.gradle.api.file.RegularFile> getInputByVariant();

    /** Validate and plan only (the CLI's --dry-run). */
    public abstract Property<Boolean> getDryRun();

    public abstract Property<Long> getTimeoutMinutes();
}
