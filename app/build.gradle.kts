plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

// One permanent signing key so installed copies can update in place. It comes only from environment
// variables set by CI from GitHub secrets (or by the developer locally). No key is ever committed.
val lamKeystore: String? = System.getenv("LAMSS_KEYSTORE_FILE")?.takeIf { it.isNotBlank() }

android {
    namespace = "com.lam.sscanner"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.lam.sscanner"
        minSdk = 26
        targetSdk = 35
        // Set by CI: v1.01 = 101, v1.02 = 102, ... (local builds fall back to a dev version)
        versionCode = (findProperty("appVersionCode") as String?)?.toInt() ?: 100
        versionName = (findProperty("appVersionName") as String?) ?: "1.00-dev"
    }

    signingConfigs {
        if (lamKeystore != null) {
            create("lam") {
                storeFile = file(lamKeystore)
                storePassword = System.getenv("LAMSS_KEYSTORE_PASSWORD")
                // Optional: alias defaults to "lamss" and the key password to the keystore password.
                keyAlias = System.getenv("LAMSS_KEY_ALIAS")?.takeIf { it.isNotBlank() } ?: "lamss"
                keyPassword = System.getenv("LAMSS_KEY_PASSWORD")?.takeIf { it.isNotBlank() } ?: storePassword
            }
        }
    }

    buildTypes {
        debug {
            if (lamKeystore != null) signingConfig = signingConfigs.getByName("lam")
        }
        // Published builds are release builds (not debuggable). Without the permanent key they fall back to the
        // temporary debug key, like before, so CI still produces an installable APK.
        release {
            signingConfig = signingConfigs.getByName(if (lamKeystore != null) "lam" else "debug")
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
    // Lint runs in development; it must not block a release build on a warning.
    lint { checkReleaseBuilds = false }
    packaging {
        resources.excludes += setOf("META-INF/{AL2.0,LGPL2.1}", "META-INF/versions/9/previous-compilation-data.bin")
    }
}

dependencies {
    implementation(project(":engine"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons)
    implementation(libs.room.runtime)
    implementation(libs.room.ktx)
    ksp(libs.room.compiler)
    implementation(libs.coroutines.android)
    implementation(libs.serialization.json)
    debugImplementation(libs.compose.ui.tooling)
    testImplementation(libs.junit)
}
