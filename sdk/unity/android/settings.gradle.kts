pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
rootProject.name = "sentomaru-unity"
// standalone build, like the React Native and Flutter plugins: the native SDK comes from the local Maven repository built
// from sdk/android (see build.gradle.kts); the bridge core is compiled from sdk/hybrid-core.
