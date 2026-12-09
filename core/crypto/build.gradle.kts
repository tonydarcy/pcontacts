// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

// Kotlin Multiplatform per ADR-0028. BouncyCastle-backed code stays in jvmMain;
// platform-neutral types and helpers live in commonMain. iOS targets compile
// only on macOS hosts (CI: .github/workflows/ios.yml).
kotlin {
    jvm {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        jvmMain.dependencies {
            implementation(libs.bundles.bouncycastle)
        }
        jvmTest.dependencies {
            implementation(libs.junit)
        }
    }
}

// detekt's plain `detekt` task only scans src/main and src/test by default.
detekt {
    source.setFrom("src/commonMain/kotlin", "src/jvmMain/kotlin", "src/jvmTest/kotlin")
}
