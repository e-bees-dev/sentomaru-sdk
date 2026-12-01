package br.com.ebees.sentomaru.protect.gradle;

import java.io.File;

/** What a successful run leaves: the report always, the protected artifact unless the run was a dry run. */
public final class ProtectResult {
    public final File report;
    public final File protectedArtifact;
    public final String protectedSha256;

    ProtectResult(File report, File protectedArtifact, String protectedSha256) {
        this.report = report;
        this.protectedArtifact = protectedArtifact;
        this.protectedSha256 = protectedSha256;
    }
}
