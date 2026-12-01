import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.compose.multiplatform)
}

val repoRoot: File = rootProject.projectDir.parentFile

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
    }
}

dependencies {
    implementation(project(":compose-ui"))
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.coroutines.swing)
    implementation(libs.compose.runtime)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.compose.ui)
    implementation(libs.compose.desktop)

    testImplementation(libs.kotlin.test)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.compose.ui.test)
}

compose.desktop {
    application {
        mainClass = "com.cloudwalkerlabs.mykeepass.desktop.MainKt"

        // Authoritative vault data and Argon2id live in Rust; cap JVM heap cleanly.
        jvmArgs += listOf("-Xmx256m")

        nativeDistributions {
            targetFormats(TargetFormat.Dmg, TargetFormat.Deb, TargetFormat.Msi)
            packageName = "MyKeePassCompose"
            packageVersion = "1.0.0"
            description = "MyKeePass Compose Multiplatform vertical slice (M3 preview)"
            vendor = "Cloudwalker Labs"

            modules(
                "java.desktop",
                "java.logging",
                "java.naming",
                "jdk.unsupported",
            )

            macOS {
                bundleID = "com.cloudwalkerlabs.mykeepass.compose"
            }
        }
    }
}

tasks.withType<Test> {
    dependsOn(":client:stageDesktopNativeLib")
    systemProperty("mykeepass.fixturesDir", repoRoot.resolve("tests/fixtures").absolutePath)
    systemProperty("mykeepass.repoRoot", repoRoot.absolutePath)
    System.getProperty("mykeepass.captureScreenshotsDir")?.let {
        systemProperty("mykeepass.captureScreenshotsDir", it)
    }
    systemProperty("java.awt.headless", "true")
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = true
    }
}
