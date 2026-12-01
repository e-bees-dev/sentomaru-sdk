// G-03h: Gradle plugin `br.com.ebees.sentomaru.protect` (spec G-03h in the private repository). A thin task that, AFTER the
// bundle, verifies the signed `sentomaru protect` CLI distribution and runs the CLI on the bundle. It re-implements nothing
// of the CLI (the controls, the profile and the report are the CLI's) and has no dependency beyond the Gradle API: plain Java,
// so it adds nothing to the client's build classpath. Off unless `sentomaru.protect.enabled=true`.
plugins {
    `java-library`
    `java-gradle-plugin`
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(11)
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

gradlePlugin {
    plugins {
        create("sentomaruProtect") {
            id = "br.com.ebees.sentomaru.protect"
            implementationClass = "br.com.ebees.sentomaru.protect.gradle.SentomaruProtectPlugin"
        }
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}

tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
