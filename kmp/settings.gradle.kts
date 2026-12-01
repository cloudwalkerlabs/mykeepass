pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "mykeepass-kmp"
include(":client")
include(":compose-ui")
include(":desktop-app")
include(":android-app")
