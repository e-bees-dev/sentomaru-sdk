// Verificador de servidor Java/Spring do Sentomaru (S1+S2). Sem plugins externos: só java-library e maven-publish.
pluginManagement {
    repositories { mavenCentral(); gradlePluginPortal() }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { mavenCentral() }
}

rootProject.name = "sentomaru-java"
include(":sentomaru-core", ":sentomaru-spring-boot-starter")
