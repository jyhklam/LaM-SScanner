plugins {
    alias(libs.plugins.kotlin.jvm)
}

kotlin {
    jvmToolchain(17)
    compilerOptions {
        // Android 8 (minSdk 26) only has Java 8 library APIs: make the compiler reject newer JDK calls.
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_1_8)
        freeCompilerArgs.add("-Xjdk-release=1.8")
    }
}

// Keep Java's target in step with Kotlin's (toolchain stays 17; compatibility can't be set alongside a toolchain).
tasks.withType<JavaCompile>().configureEach { options.release.set(8) }

dependencies {
    implementation(libs.serialization.json)
    implementation(libs.apksig)
    implementation(libs.dexlib2)
    testImplementation(libs.junit)
}

sourceSets {
    // Rule JSON lives in the app's assets/rules/ (spec requirement); tests read the same files.
    test { resources.srcDir("../app/src/main/assets") }
}

tasks.test {
    maxHeapSize = "2g"
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
