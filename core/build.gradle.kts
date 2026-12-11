// Everything that can be tested without a phone: the parser, the masking, the card commands.
plugins {
    id("org.jetbrains.kotlin.jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    testImplementation(kotlin("test-junit"))
}

tasks.test {
    // ReadOnlyTest reads the app's sources: run it again when they change.
    inputs.dir(rootProject.file("app/src"))
}
