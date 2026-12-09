plugins {
    id("com.android.application")
}

dependencies {
    implementation("androidx.credentials:credentials:1.6.0")
}

android {
    namespace = "dev.fanchao.mykeepass"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.fanchao.mykeepass"
        minSdk = 26
        targetSdk = 36
        versionCode = providers.gradleProperty("mykeepassVersionCode").map(String::toInt).getOrElse(1)
        versionName = providers.gradleProperty("mykeepassVersionName").getOrElse("dev")
        testInstrumentationRunner = "dev.fanchao.mykeepass.AdapterInstrumentation"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // cargo-about generates these before Gradle runs.
    val noticesDir = rootProject.layout.buildDirectory.dir("generated/notices").get().asFile
    sourceSets.getByName("main").assets.directories.add(noticesDir.absolutePath)

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}
