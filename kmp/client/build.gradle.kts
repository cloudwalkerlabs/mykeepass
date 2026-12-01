import org.gradle.api.tasks.bundling.Jar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.apple.XCFramework
import java.util.Locale

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.android.kmp.library)
}

val repoRoot: File = rootProject.projectDir.parentFile
val rustProfile: String = (findProperty("mykeepass.rustProfile") as? String) ?: "debug"
val isReleaseRust: Boolean = rustProfile == "release"
val cargoProfileDir: String = if (isReleaseRust) "release" else "debug"

val hostOsRaw: String = System.getProperty("os.name").lowercase(Locale.ROOT)
val hostArchRaw: String = System.getProperty("os.arch").lowercase(Locale.ROOT)
val isMacHost: Boolean = hostOsRaw.contains("mac")
val isWindowsHost: Boolean = hostOsRaw.contains("win")

val hostPlatformTag: String = run {
    val osTag = when {
        isMacHost -> "macos"
        isWindowsHost -> "windows"
        else -> "linux"
    }
    val archTag = when {
        hostArchRaw.contains("aarch64") || hostArchRaw.contains("arm64") -> "aarch64"
        else -> "x86_64"
    }
    "$osTag-$archTag"
}

val hostSharedLibName: String = when {
    isMacHost -> "libmykeepass_bridge.dylib"
    isWindowsHost -> "mykeepass_bridge.dll"
    else -> "libmykeepass_bridge.so"
}

val cargoBin: String = System.getenv("CARGO")
    ?: File(System.getProperty("user.home"), ".cargo/bin/cargo").takeIf { it.canExecute() }?.absolutePath
    ?: "cargo"

val generatedDesktopNativeDir = layout.buildDirectory.dir("generated/native-resources")
val generatedAndroidJniDir = layout.buildDirectory.dir("generated/android-jniLibs")

val cargoBuildDesktopHost = tasks.register<Exec>("cargoBuildDesktopHost") {
    group = "rust"
    description = "Build mykeepass-bridge shared library for the host desktop JVM"
    workingDir = repoRoot
    val args = mutableListOf(cargoBin, "build", "-p", "mykeepass-bridge", "--locked")
    if (isReleaseRust) args += "--release"
    commandLine(args)
    inputs.dir(repoRoot.resolve("crates/mykeepass-bridge/src"))
    inputs.file(repoRoot.resolve("crates/mykeepass-bridge/Cargo.toml"))
    inputs.dir(repoRoot.resolve("crates/mykeepass-service/src"))
    inputs.file(repoRoot.resolve("Cargo.lock"))
    outputs.file(repoRoot.resolve("target/$cargoProfileDir/$hostSharedLibName"))
}

val stageDesktopNativeLib = tasks.register<Copy>("stageDesktopNativeLib") {
    group = "rust"
    description = "Stage host desktop shared library into packaged JVM resources"
    dependsOn(cargoBuildDesktopHost)
    from(repoRoot.resolve("target/$cargoProfileDir/$hostSharedLibName"))
    into(generatedDesktopNativeDir.map { it.dir("META-INF/native/$hostPlatformTag") })
}

fun findAndroidSdkDir(): File? {
    val candidates = listOfNotNull(
        System.getenv("ANDROID_HOME"),
        System.getenv("ANDROID_SDK_ROOT"),
        File(System.getProperty("user.home"), "Library/Android/sdk").absolutePath,
    )
    return candidates.map(::File).firstOrNull { it.isDirectory }
}

fun findAndroidLinker(abiTriple: String, apiLevel: Int): File? {
    val sdk = findAndroidSdkDir() ?: return null
    val pinnedNdk = (findProperty("mykeepass.androidNdkVersion") as? String) ?: "28.2.13676358"
    val ndkDir = sdk.resolve("ndk/$pinnedNdk").takeIf { it.isDirectory }
        ?: sdk.resolve("ndk").listFiles()?.filter { it.isDirectory }?.maxByOrNull { it.name }
        ?: return null
    val hostTag = when {
        isMacHost -> "darwin-x86_64"
        isWindowsHost -> "windows-x86_64"
        else -> "linux-x86_64"
    }
    val ext = if (isWindowsHost) ".cmd" else ""
    return ndkDir.resolve("toolchains/llvm/prebuilt/$hostTag/bin/${abiTriple}${apiLevel}-clang$ext")
        .takeIf { it.isFile }
}

val androidApiLevel: Int = ((findProperty("mykeepass.androidApiLevel") as? String)?.toIntOrNull()) ?: 26

val cargoBuildAndroidArm64 = tasks.register<Exec>("cargoBuildAndroidArm64") {
    group = "rust"
    description = "Cross-compile mykeepass-bridge cdylib for Android arm64-v8a"
    workingDir = repoRoot
    doFirst {
        val linker = findAndroidLinker("aarch64-linux-android", androidApiLevel)
            ?: error("Android NDK clang linker not found for aarch64-linux-android$androidApiLevel")
        environment("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", linker.absolutePath)
    }
    val args = mutableListOf(
        cargoBin,
        "build",
        "-p",
        "mykeepass-bridge",
        "--target",
        "aarch64-linux-android",
        "--locked",
    )
    if (isReleaseRust) args += "--release"
    commandLine(args)
    outputs.file(repoRoot.resolve("target/aarch64-linux-android/$cargoProfileDir/libmykeepass_bridge.so"))
}

val stageAndroidArm64NativeLib = tasks.register<Copy>("stageAndroidArm64NativeLib") {
    group = "rust"
    description = "Stage Android arm64-v8a libmykeepass_bridge.so for AAR packaging"
    dependsOn(cargoBuildAndroidArm64)
    from(repoRoot.resolve("target/aarch64-linux-android/$cargoProfileDir/libmykeepass_bridge.so"))
    into(generatedAndroidJniDir.map { it.dir("arm64-v8a") })
}

val cargoBuildIosArm64 = tasks.register<Exec>("cargoBuildIosArm64") {
    group = "rust"
    description = "Cross-compile mykeepass-bridge staticlib for iOS device (aarch64-apple-ios)"
    onlyIf { isMacHost }
    workingDir = repoRoot
    val args = mutableListOf(
        cargoBin,
        "build",
        "-p",
        "mykeepass-bridge",
        "--target",
        "aarch64-apple-ios",
        "--locked",
    )
    if (isReleaseRust) args += "--release"
    commandLine(args)
    outputs.file(repoRoot.resolve("target/aarch64-apple-ios/$cargoProfileDir/libmykeepass_bridge.a"))
}

val cargoBuildIosSimulatorArm64 = tasks.register<Exec>("cargoBuildIosSimulatorArm64") {
    group = "rust"
    description = "Cross-compile mykeepass-bridge staticlib for iOS Simulator (aarch64-apple-ios-sim)"
    onlyIf { isMacHost }
    workingDir = repoRoot
    val args = mutableListOf(
        cargoBin,
        "build",
        "-p",
        "mykeepass-bridge",
        "--target",
        "aarch64-apple-ios-sim",
        "--locked",
    )
    if (isReleaseRust) args += "--release"
    commandLine(args)
    outputs.file(repoRoot.resolve("target/aarch64-apple-ios-sim/$cargoProfileDir/libmykeepass_bridge.a"))
}

kotlin {
    applyDefaultHierarchyTemplate()

    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_21)
        }
    }

    android {
        namespace = "com.cloudwalkerlabs.mykeepass.client"
        compileSdk = 36
        minSdk = 26
        withHostTestBuilder {}
        withDeviceTestBuilder {
            sourceSetTreeName = "test"
        }.configure {
            instrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        }
    }

    val xcf = XCFramework("MyKeePassClient")
    val iosDeviceLibDir = repoRoot.resolve("target/aarch64-apple-ios/$cargoProfileDir").absolutePath
    val iosSimLibDir = repoRoot.resolve("target/aarch64-apple-ios-sim/$cargoProfileDir").absolutePath

    iosArm64 {
        compilations.getByName("main") {
            cinterops.create("mykeepass_bridge") {
                definitionFile.set(file("src/nativeInterop/cinterop/mykeepass_bridge.def"))
                includeDirs(repoRoot.resolve("crates/mykeepass-bridge/include"))
            }
        }
        binaries.framework {
            baseName = "MyKeePassClient"
            isStatic = true
            linkerOpts("-L$iosDeviceLibDir", "-lmykeepass_bridge")
            xcf.add(this)
        }
    }

    iosSimulatorArm64 {
        compilations.getByName("main") {
            cinterops.create("mykeepass_bridge") {
                definitionFile.set(file("src/nativeInterop/cinterop/mykeepass_bridge.def"))
                includeDirs(repoRoot.resolve("crates/mykeepass-bridge/include"))
            }
        }
        binaries.framework {
            baseName = "MyKeePassClient"
            isStatic = true
            linkerOpts("-L$iosSimLibDir", "-lmykeepass_bridge")
            xcf.add(this)
        }
        binaries.getTest("DEBUG").linkerOpts("-L$iosSimLibDir", "-lmykeepass_bridge")
    }

    sourceSets {
        val commonMain = getByName("commonMain") {
            dependencies {
                implementation(libs.kotlinx.coroutines.core)
                implementation(libs.kotlinx.serialization.json)
            }
        }
        val jvmAndAndroidMain = create("jvmAndAndroidMain") {
            dependsOn(commonMain)
        }
        getByName("jvmMain") {
            dependsOn(jvmAndAndroidMain)
            resources.srcDir(generatedDesktopNativeDir)
        }
        getByName("androidMain") {
            dependsOn(jvmAndAndroidMain)
        }
        getByName("commonTest") {
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.kotlinx.coroutines.test)
            }
        }
        getByName("jvmTest") {
            dependencies {
                implementation(libs.kotlin.test)
            }
        }
        getByName("androidDeviceTest") {
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.androidx.test.runner)
                implementation(libs.androidx.test.junit)
            }
        }
    }
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addStaticSourceDirectory(
            generatedAndroidJniDir.get().asFile.absolutePath,
        )
    }
}

tasks.named("jvmProcessResources") {
    dependsOn(stageDesktopNativeLib)
}

tasks.named<Test>("jvmTest") {
    dependsOn(stageDesktopNativeLib, "jvmJar")
    systemProperty("mykeepass.protocolDir", repoRoot.resolve("protocol/v1").absolutePath)
    systemProperty("mykeepass.fixturesDir", repoRoot.resolve("tests/fixtures").absolutePath)
    doFirst {
        systemProperty(
            "mykeepass.packagedJar",
            tasks.named<Jar>("jvmJar").get().archiveFile.get().asFile.absolutePath,
        )
        systemProperty(
            "mykeepass.runtimeClasspath",
            configurations.getByName("jvmRuntimeClasspath").asPath,
        )
    }
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = true
    }
}

tasks.configureEach {
    if (name.contains("IosArm64") && (name.startsWith("link") || name.startsWith("assemble"))) {
        dependsOn(cargoBuildIosArm64)
    }
    if (name.contains("IosSimulatorArm64") && (name.startsWith("link") || name.startsWith("assemble"))) {
        dependsOn(cargoBuildIosSimulatorArm64)
    }
    if (name.contains("Android") && (name.contains("JniLib") || name == "bundleAndroidMainAar")) {
        dependsOn(stageAndroidArm64NativeLib)
    }
}
