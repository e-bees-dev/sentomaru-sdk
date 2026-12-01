// K0 (docs/sdk/kmp-uso-nativo.md): minimal KMP project that uses the NATIVE Sentomaru SDKs. Own Gradle build, outside
// sdk/android/settings.gradle.kts. Run with the wrapper of sdk/android (no second wrapper jar in git):
//   sdk/android/gradlew -p sdk/kmp-native-example :shared:compileAndroidMain :androidApp:assembleDebug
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
        // The signed SDK package (ADR 0004) extracted as a local Maven layout. Here: the repository `sdk/android` publishes
        // into its build/repo with publish*ToLocalRepoRepository. Replace by the path of the extracted package in a client project.
        maven { url = uri(rootDir.resolve("../android/build/repo")) }
        google()
        mavenCentral()
    }
}

rootProject.name = "sentomaru-kmp-native-example"
include(":shared", ":androidApp")
