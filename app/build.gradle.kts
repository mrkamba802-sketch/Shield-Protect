plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val releaseStoreFile = System.getenv("SHIELD_RELEASE_STORE_FILE")
val releaseStorePassword = System.getenv("SHIELD_RELEASE_STORE_PASSWORD")
val releaseKeyAlias = System.getenv("SHIELD_RELEASE_KEY_ALIAS")
val releaseKeyPassword = System.getenv("SHIELD_RELEASE_KEY_PASSWORD")
val releaseSigningConfigured = listOf(
    releaseStoreFile,
    releaseStorePassword,
    releaseKeyAlias,
    releaseKeyPassword
).all { !it.isNullOrBlank() }

android {
    namespace = "com.shieldprotect.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.shieldprotect.app"
        minSdk = 30
        targetSdk = 36
        versionCode = 32
        versionName = "1.31"
    }

    signingConfigs {
        create("release") {
            if (releaseSigningConfigured) {
                storeFile = file(releaseStoreFile!!)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

gradle.taskGraph.whenReady {
    if (allTasks.any { it.name == "assembleRelease" } && !releaseSigningConfigured) {
        throw GradleException(
            "Release APK signing is not configured. Add the SHIELD_RELEASE_* GitHub Actions secrets first."
        )
    }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    implementation("androidx.exifinterface:exifinterface:1.4.2")
    testImplementation("junit:junit:4.13.2")
}
