plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.kapt")
    id("com.google.dagger.hilt.android")
}

android {
    namespace = "com.tunnelcheck.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.tunnelcheck.app"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("armeabi-v7a", "arm64-v8a", "x86", "x86_64")
            isUniversalApk = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    composeOptions {
        kotlinCompilerExtensionVersion = "1.5.10"
    }

    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

// The Go engine AAR is built locally from the in-tree engine/ sources by
// scripts/build_go_aar.sh (Linux/macOS) or scripts/build_go_aar.ps1
// (Windows); it is not downloaded and not committed. Exactly this one
// explicit file is a dependency -- never a libs/*.aar fileTree, so an
// unverified binary dropped into libs/ cannot become trusted silently.
// GoEngineBridge imports tunnelengine.Tunnelengine from this AAR, so the
// app does not compile without it; fail fast with the remedy instead of
// an unresolved-reference error.
val tunnelEngineAar = layout.projectDirectory.file("libs/tunnelengine.aar")

tasks.register("verifyTunnelEngineAar") {
    doLast {
        check(tunnelEngineAar.asFile.isFile) {
            "Missing app/libs/tunnelengine.aar. Build it from engine/ first: " +
                "scripts/build_go_aar.sh (Linux/macOS) or " +
                "scripts/build_go_aar.ps1 (Windows), with ANDROID_HOME set " +
                "and Go + gomobile/gobind on PATH. See WhitednsTC/README.md."
        }
    }
}
tasks.named("preBuild") { dependsOn("verifyTunnelEngineAar") }

dependencies {
    implementation(files(tunnelEngineAar.asFile))
    implementation(platform("androidx.compose:compose-bom:2024.06.00"))
    implementation("androidx.activity:activity-compose:1.9.0")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.3")
    implementation("androidx.navigation:navigation-compose:2.7.7")
    implementation("androidx.work:work-runtime-ktx:2.9.0")

    implementation("com.google.dagger:hilt-android:2.51.1")
    kapt("com.google.dagger:hilt-android-compiler:2.51.1")
    implementation("androidx.hilt:hilt-navigation-compose:1.2.0")
    implementation("androidx.hilt:hilt-work:1.2.0")
    kapt("androidx.hilt:hilt-compiler:1.2.0")

    implementation("androidx.room:room-runtime:2.6.1")
    implementation("androidx.room:room-ktx:2.6.1")
    kapt("androidx.room:room-compiler:2.6.1")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.6.3")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.8.1")
    debugImplementation("androidx.compose.ui:ui-tooling")
}
