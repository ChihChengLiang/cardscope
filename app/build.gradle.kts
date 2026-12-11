import com.android.build.api.artifact.SingleArtifact

plugins {
    id("com.android.application")
}

// The only permission the installed app may ask for. checkPermissions holds the merged manifest to it.
val allowedPermissions = setOf("android.permission.NFC")

// The release key comes from the environment (the GitHub Actions secrets). Without it a release build is unsigned.
val keystore: String? = System.getenv("CARDSCOPE_KEYSTORE")
val buildNumber = System.getenv("CARDSCOPE_BUILD_NUMBER")?.toInt() ?: 1

android {
    namespace = "cardscope.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "cardscope.app"
        minSdk = 29
        targetSdk = 36
        versionCode = buildNumber
        versionName = "0.1.$buildNumber"
    }

    signingConfigs {
        if (keystore != null) {
            create("release") {
                storeFile = file(keystore)
                storeType = "pkcs12"
                storePassword = System.getenv("CARDSCOPE_KEYSTORE_PASSWORD")
                keyAlias = "cardscope"
                keyPassword = System.getenv("CARDSCOPE_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            // Installs next to the release app: the two are signed with different keys.
            applicationIdSuffix = ".dev"
        }
        release {
            isMinifyEnabled = false
            if (keystore != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
}

abstract class CheckPermissions : DefaultTask() {
    @get:InputFile
    abstract val manifest: RegularFileProperty

    @get:Input
    abstract val allowed: SetProperty<String>

    @TaskAction
    fun check() {
        val asked = Regex("<uses-permission[^>]*?android:name=\"([^\"]+)\"")
            .findAll(manifest.get().asFile.readText()).map { it.groupValues[1] }.toSet()
        val extra = asked - allowed.get()
        if (extra.isNotEmpty()) throw GradleException("The app asks for permissions it must not have: $extra")
    }
}

androidComponents {
    onVariants { variant ->
        val name = variant.name.replaceFirstChar { it.uppercase() }
        val check = tasks.register<CheckPermissions>("check${name}Permissions") {
            manifest.set(variant.artifacts.get(SingleArtifact.MERGED_MANIFEST))
            allowed.set(allowedPermissions)
        }
        tasks.matching { it.name == "assemble$name" }.configureEach { dependsOn(check) }
    }
}
