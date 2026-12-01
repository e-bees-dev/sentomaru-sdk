// L1 (docs/sdk/kmp-desenho.md §14): the event lab, one Compose Multiplatform app with two hosts, over the Sentomaru KMP module. Own Gradle build; run with the
// wrapper of sdk/android:  sdk/android/gradlew -p sdk/kmp/lab :androidApp:assembleDebug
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
        // The KMP module and the native SDK as local Maven layouts (the signed package, extracted, in a client project).
        maven { url = uri(rootDir.resolve("../build/repo")) }
        maven { url = uri(rootDir.resolve("../../android/build/repo")) }
        google()
        mavenCentral()
    }
}

rootProject.name = "sentomaru-kmp-lab"
include(":shared", ":androidApp")
