package br.com.ebees.sentomaru.protect.gradle;

import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** The real runner. The environment is inherited as is (signing passwords and the builder token travel there, never on the command line). */
public final class SystemProcessRunner implements ProcessRunner {
    @Override
    public int run(List<String> command, File stdout, File stderr, long timeoutMinutes) {
        ProcessBuilder builder = new ProcessBuilder(command)
            .redirectInput(ProcessBuilder.Redirect.from(new File(System.getProperty("os.name").toLowerCase().contains("win") ? "NUL" : "/dev/null")))
            .redirectOutput(stdout)
            .redirectError(stderr);
        try {
            Process process = builder.start();
            if (!process.waitFor(timeoutMinutes, TimeUnit.MINUTES)) {
                process.destroyForcibly();
                throw new ProtectRefusal("process-timeout", "a command did not finish in " + timeoutMinutes + " minutes and was stopped");
            }
            return process.exitValue();
        } catch (IOException e) {
            throw new ProtectRefusal("process-unavailable", "could not start " + command.get(0));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ProtectRefusal("process-timeout", "interrupted while waiting for a command");
        }
    }
}
