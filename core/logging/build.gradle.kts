// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

// Kotlin Multiplatform per docs/IOS_PLAN.md phase 1: the JVM target keeps this
// module pure-JVM for Android consumers (ADR-0011); the iOS targets feed the
// iOS app. iOS targets compile only on macOS hosts (CI: .github/workflows/ios.yml).
kotlin {
    jvm {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        jvmTest.dependencies {
            implementation(libs.junit)
        }
    }
}

// detekt's plain `detekt` task only scans src/main and src/test by default.
detekt {
    source.setFrom("src/commonMain/kotlin", "src/jvmMain/kotlin", "src/iosMain/kotlin", "src/jvmTest/kotlin")
}

// The Android logcat bridge lives in :app under io.pcontacts.app.logging; the
// PcontactsSensitiveLog rule exempts both that package and this one.
// Android Lint isn't run on pure-JVM modules; the detekt equivalent for
// this module lands when its source surface grows beyond the redacting
// logger.
