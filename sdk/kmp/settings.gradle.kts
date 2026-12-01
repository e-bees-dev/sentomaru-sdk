// K2 (docs/sdk/kmp-desenho.md §9): the KMP module. Own Gradle build, outside sdk/android/settings.gradle.kts.
// Run with the wrapper of sdk/android (no second wrapper jar in git): ../android/gradlew -p sdk/kmp <task>.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // The native Android SDK, published by `sdk/android` (publish*ToLocalRepoRepository) into its build/repo.
        maven { url = uri(rootDir.resolve("../android/build/repo")) }
        google()
        mavenCentral()
    }
}

rootProject.name = "sentomaru-kmp"
include(":sentomaru-kmp")
