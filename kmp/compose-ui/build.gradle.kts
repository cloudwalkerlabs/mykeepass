import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.apple.XCFramework

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.compose.multiplatform)
    alias(libs.plugins.android.kmp.library)
}

val repoRoot: File = rootProject.projectDir.parentFile
val rustProfile: String = (findProperty("mykeepass.rustProfile") as? String) ?: "debug"
val cargoProfileDir: String = if (rustProfile == "release") "release" else "debug"

kotlin {
    applyDefaultHierarchyTemplate()

    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_21)
        }
    }

    android {
        namespace = "com.cloudwalkerlabs.mykeepass.ui"
        compileSdk {
            version = release(37) {
                minorApiLevel = 1
            }
        }
        minSdk = 26
    }

    val xcf = XCFramework("MyKeePassComposeApp")
    val iosDeviceLibDir = repoRoot.resolve("target/aarch64-apple-ios/$cargoProfileDir").absolutePath
    val iosSimLibDir = repoRoot.resolve("target/aarch64-apple-ios-sim/$cargoProfileDir").absolutePath

    iosArm64 {
        binaries.framework {
            baseName = "MyKeePassComposeApp"
            isStatic = true
            export(project(":client"))
            linkerOpts("-L$iosDeviceLibDir", "-lmykeepass_bridge")
            xcf.add(this)
        }
    }

    iosSimulatorArm64 {
        binaries.framework {
            baseName = "MyKeePassComposeApp"
            isStatic = true
            export(project(":client"))
            linkerOpts("-L$iosSimLibDir", "-lmykeepass_bridge")
            xcf.add(this)
        }
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":client"))
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.compose.runtime)
            implementation(libs.compose.foundation)
            implementation(libs.compose.material3)
            implementation(libs.compose.ui)
        }
        jvmMain.dependencies {
            implementation(libs.kotlinx.coroutines.swing)
            implementation(libs.compose.desktop)
        }
        androidMain.dependencies {
            implementation(libs.kotlinx.coroutines.android)
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.compose.ui.test)
            implementation(libs.compose.desktop)
        }
    }
}

tasks.named<Test>("jvmTest") {
    dependsOn(":client:stageDesktopNativeLib")
    systemProperty("mykeepass.fixturesDir", repoRoot.resolve("tests/fixtures").absolutePath)
    systemProperty("mykeepass.repoRoot", repoRoot.absolutePath)
    systemProperty("java.awt.headless", "true")
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = true
    }
}

tasks.configureEach {
    if (name.contains("IosArm64") && (name.startsWith("link") || name.startsWith("assemble"))) {
        dependsOn(":client:cargoBuildIosArm64")
    }
    if (name.contains("IosSimulatorArm64") && (name.startsWith("link") || name.startsWith("assemble"))) {
        dependsOn(":client:cargoBuildIosSimulatorArm64")
    }
}
