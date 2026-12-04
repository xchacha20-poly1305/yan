import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import org.gradle.jvm.tasks.Jar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

abstract class GenerateCliVersionTask : DefaultTask() {
    @get:Input
    abstract val versionName: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val dir = outputDir.get().asFile
        dir.mkdirs()
        dir.resolve("yan-cli-version.properties").writeText("version=${versionName.get()}\n", Charsets.UTF_8)
    }
}

val generateCliVersion = tasks.register<GenerateCliVersionTask>("generateCliVersion") {
    description = "Generate the version for CLI"
    versionName.set(providers.gradleProperty("VERSION_NAME"))
    outputDir.set(layout.buildDirectory.dir("generated/resources/cliVersion"))
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_1_8)
        freeCompilerArgs.add("-Xjdk-release=8")
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}

application {
    mainClass.set("io.github.xchacha20_poly1305.yan.cli.MainKt")
}

sourceSets {
    main {
        resources.srcDir(generateCliVersion.map { it.outputDir })
    }
}

dependencies {
    implementation(project(":"))
    implementation(libs.clikt)
    testImplementation(libs.junit)
    testImplementation(libs.kotlin.test.junit)
}

val projectLicense = rootProject.layout.projectDirectory.file("LICENSE")
val cliVersion = providers.gradleProperty("VERSION_NAME")

val fatJar = tasks.register<Jar>("fatJar") {
    group = "build"
    description = "Assembles an executable fat JAR containing yan-cli and all runtime dependencies."
    archiveBaseName.set("yan-cli")
    archiveVersion.set(cliVersion)
    archiveClassifier.set("")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE

    manifest {
        attributes(
            "Main-Class" to "io.github.xchacha20_poly1305.yan.cli.MainKt",
            "Implementation-Version" to cliVersion,
            "Multi-Release" to "true",
        )
    }

    from(sourceSets.main.get().output)
    from(
        configurations.runtimeClasspath.map { cp ->
            cp.files.map { file ->
                if (file.isDirectory) file else zipTree(file)
            }
        },
    ) {
        exclude(
            "META-INF/*.SF",
            "META-INF/*.DSA",
            "META-INF/*.RSA",
            "META-INF/MANIFEST.MF",
            "META-INF/versions/*/module-info.class",
            "module-info.class",
        )
    }
    dependsOn(configurations.runtimeClasspath)
    from(projectLicense) {
        into("META-INF")
    }
}

tasks.named("assemble") {
    dependsOn(fatJar)
}

tasks.test {
    useJUnit()
    maxHeapSize = "2g"
    dependsOn(fatJar)
    systemProperty("yan.cli.fatJar", fatJar.flatMap { it.archiveFile }.get().asFile.absolutePath)
}
