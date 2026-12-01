package br.com.ebees.sentomaru.protect.gradle;

import java.io.File;
import java.util.List;

/** Runs one external command. Output goes to files, never to the build log: the CLI report is the record, and a pipe cannot fill up and stall the child. */
public interface ProcessRunner {
    /** @return the exit code; throws {@link ProtectRefusal} {@code process-timeout} when the command outlives {@code timeoutMinutes}. */
    int run(List<String> command, File stdout, File stderr, long timeoutMinutes);
}
