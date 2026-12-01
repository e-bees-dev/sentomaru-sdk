// Resolução reprodutível (como sdk/android): toda configuração é travada (gradle.lockfile por módulo; atualizar de propósito com
// `./gradlew dependencies --write-locks`) e os checksums ficam em gradle/verification-metadata.xml.
allprojects {
    group = property("sentomaru.mavenGroup") as String
    version = property("sentomaru.verifierVersion") as String

    dependencyLocking {
        lockAllConfigurations()
    }
}

subprojects {
    apply(plugin = "java-library")
    apply(plugin = "maven-publish")

    extensions.configure<JavaPluginExtension> {
        toolchain.languageVersion.set(JavaLanguageVersion.of(17))
        withSourcesJar()
    }

    tasks.withType<JavaCompile>().configureEach {
        options.release.set(17)
        options.encoding = "UTF-8"
        options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror", "-parameters"))
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        // O núcleo lê os vetores compartilhados do repositório; o caminho vai por propriedade para não depender do cwd.
        systemProperty("sentomaru.repoRoot", rootProject.projectDir.resolve("../..").canonicalPath)
        testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
    }

    // NADA é publicado daqui: só um repositório local em build/ para conferir o POM. Registro (CodeArtifact) é a fatia S3e/S8.
    extensions.configure<PublishingExtension> {
        repositories {
            maven {
                name = "localRepo"
                url = uri(layout.buildDirectory.dir("local-repo"))
            }
        }
    }
}
