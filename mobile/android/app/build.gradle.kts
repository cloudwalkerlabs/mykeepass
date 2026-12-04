plugins {
    id("com.android.application")
}

android {
    namespace = "dev.fanchao.mykeepass"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.fanchao.mykeepass"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0-m1"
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

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}
