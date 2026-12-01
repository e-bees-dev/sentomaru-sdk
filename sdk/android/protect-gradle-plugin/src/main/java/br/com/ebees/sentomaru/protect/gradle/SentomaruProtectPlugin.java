package br.com.ebees.sentomaru.protect.gradle;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.gradle.api.GradleException;
import org.gradle.api.Plugin;
import org.gradle.api.Project;
import org.gradle.api.Task;

/**
 * {@code id("br.com.ebees.sentomaru.protect")}. With the flag off it registers nothing, so the build is the one the client had before. With
 * it on, it registers {@code sentomaruProtect<Variant>} per variant, which runs after {@code bundle<Variant>} when you ask for it. It does
 * NOT hook itself into {@code assemble}, {@code bundle} or {@code build}: the existing CLI step keeps working, and this task is a way to run
 * the same CLI inside Gradle, not a second path with other rules.
 */
public final class SentomaruProtectPlugin implements Plugin<Project> {
    static final String ENABLED_PROPERTY = "sentomaru.protect.enabled";
    private static final Pattern VARIANT = Pattern.compile("[a-z][A-Za-z0-9]{0,40}");

    @Override
    public void apply(Project project) {
        SentomaruProtectExtension ext = project.getExtensions().create("sentomaruProtect", SentomaruProtectExtension.class);
        ext.getEnabled().convention(project.getProviders().gradleProperty(ENABLED_PROPERTY).map(Boolean::parseBoolean).orElse(false));
        ext.getVariants().convention(List.of("release"));
        ext.getPython().convention("python3");
        ext.getExpectRepository().convention("e-bees-dev/Sentomaru");
        ext.getExpectRef().convention("refs/heads/main");
        ext.getExpectWorkflowPath().convention(".github/workflows/cli-release.yml");
        ext.getDryRun().convention(false);
        ext.getTimeoutMinutes().convention(30L);

        project.afterEvaluate(p -> {
            if (!ext.getEnabled().get()) return;
            for (String variant : ext.getVariants().get()) {
                if (!VARIANT.matcher(variant).matches()) {
                    throw new GradleException("sentomaru-protect-refused: plugin-config-invalid: variant '" + variant + "' must be lower camel case, for example release or freeRelease");
                }
                String cap = variant.substring(0, 1).toUpperCase(Locale.ROOT) + variant.substring(1);
                p.getTasks().register("sentomaruProtect" + cap, SentomaruProtectTask.class, t -> {
                    t.setGroup("sentomaru");
                    t.setDescription("Verifies the signed sentomaru protect CLI and runs it on the " + variant + " bundle (G-03h).");
                    t.getVariant().set(variant);
                    t.getCliVersion().set(ext.getCliVersion());
                    t.getDistribution().set(ext.getDistribution());
                    t.getReleaseKey().set(ext.getReleaseKey());
                    t.getReleaseKeySha256().set(ext.getReleaseKeySha256());
                    t.getCosign().set(ext.getCosign());
                    t.getCosignSha256().set(ext.getCosignSha256());
                    t.getVerifier().set(ext.getVerifier());
                    t.getPython().set(ext.getPython());
                    t.getExpectRepository().set(ext.getExpectRepository());
                    t.getExpectRef().set(ext.getExpectRef());
                    t.getExpectWorkflowPath().set(ext.getExpectWorkflowPath());
                    t.getProfile().set(ext.getProfile());
                    t.getSign().set(ext.getSign());
                    t.getExtraArgs().set(ext.getExtraArgs());
                    t.getDryRun().set(ext.getDryRun());
                    t.getTimeoutMinutes().set(ext.getTimeoutMinutes());
                    t.getInputArtifact().set(ext.getInputByVariant().map(m -> m.get(variant)).orElse(
                        p.getLayout().getBuildDirectory().file("outputs/bundle/" + variant + "/" + p.getName() + "-" + variant + ".aab")));
                    t.getOutputDir().set(p.getLayout().getBuildDirectory().dir("sentomaru/" + variant));
                    // Run after the bundle, resolved when the graph is built: absent (a non-Android project) means "no ordering", and the missing bundle then refuses.
                    String bundle = "bundle" + cap;
                    t.dependsOn((Object) (java.util.concurrent.Callable<Object>) () -> {
                        Task found = p.getTasks().findByName(bundle);
                        return found == null ? List.of() : List.of(found);
                    });
                });
            }
        });
    }
}
