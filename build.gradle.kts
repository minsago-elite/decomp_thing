import com.sun.security.auth.module.UnixSystem
import java.util.HexFormat
import java.io.IOException
import java.nio.file.attribute.PosixFilePermission
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.charset.MalformedInputException
import java.util.concurrent.Executors
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.StandardOpenOption
import java.nio.channels.FileChannel
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFileAttributes
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.UserPrincipal
import java.io.File
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.channels.FileLock
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Duration
import java.util.Properties
import java.util.zip.ZipFile
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.Manifest
import org.gradle.api.tasks.testing.Test

plugins {
    kotlin("jvm") version "2.4.0"
    application
}

group = "dev.decompengine"
version = "0.1.0"

// Reuse compilation only. Qualification results must be produced by this build.
allprojects {
    tasks.configureEach {
        if (path == ":ghidra-bridge:fetchGhidra" &&
            providers.gradleProperty("ghidraInstallOverlapPrivateCache").isPresent) {
            // This task already always executes and verifies the pinned archive. With a
            // private Gradle home beneath build/, stale-output cleanup would otherwise
            // delete its seeded cache before that verification can run (including offline).
            doNotTrackState("Qualification uses a preseeded private archive cache beneath build")
        }
        if (this !is org.gradle.api.tasks.compile.JavaCompile &&
            this !is org.jetbrains.kotlin.gradle.tasks.KotlinCompile
        ) {
            outputs.doNotCacheIf("Only JVM compilation outputs may use the build cache") { true }
        }
    }
}

kotlin {
    jvmToolchain(21)
}

// ./gradlew sources gradle/repository-temp.sh to keep build-tool temporary files in the
// repository (#2008). Regenerating the wrapper rewrites ./gradlew, so re-add that line here.
tasks.named<Wrapper>("wrapper") {
    doLast {
        val script = scriptFile.toPath()
        val hook = ". \"\$APP_HOME/gradle/repository-temp.sh\""
        val lines = Files.readAllLines(script)
        val anchor = lines.indices.filter { lines[it].startsWith("DEFAULT_JVM_OPTS=") }
        check(anchor.size == 1) { "expected one DEFAULT_JVM_OPTS assignment in $script, found ${anchor.size}" }
        if (lines.getOrNull(anchor.single() + 1) != hook) {
            Files.write(script, lines.toMutableList().apply { add(anchor.single() + 1, hook) })
        }
    }
}

application {
    mainClass.set("decompengine.MainKt")
    applicationName = "llm_bin_patch"
}

tasks.named<CreateStartScripts>("startScripts") {
    // HotSpot's perf-data setup saves the working directory with a read-only open and changes into
    // /tmp/hsperfdata_<user>; from an unreadable directory it cannot change back. Only that launch disables
    // perf data, so ordinary launches keep jps, jcmd and jstat monitoring. The physical launch directory is
    // captured before Java starts and exported for the GCC CLI's working-directory binding.
    doLast {
        val script = unixScript
        // The leading newline anchors the marker to a complete assignment line, never a commented-out copy.
        val defaults = "\nDEFAULT_JVM_OPTS=\"\"\n"
        val text = script.readText()
        check(text.split(defaults).size == 2) { "generated start script no longer has one empty DEFAULT_JVM_OPTS line" }
        script.writeText(text.replace(defaults, defaults + """
            |[ -r . ] || DEFAULT_JVM_OPTS='"-XX:-UsePerfData"'
            |LLM_BIN_PATCH_LAUNCH_DIRECTORY=${'$'}( pwd -P && printf x ) || die "cannot determine the physical launch working directory"
            |LLM_BIN_PATCH_LAUNCH_DIRECTORY=${'$'}{LLM_BIN_PATCH_LAUNCH_DIRECTORY%x}
            |LLM_BIN_PATCH_LAUNCH_DIRECTORY=${'$'}{LLM_BIN_PATCH_LAUNCH_DIRECTORY%?}
            |export LLM_BIN_PATCH_LAUNCH_DIRECTORY
            |""".trimMargin()))
    }
}

val frontendDirectory = layout.projectDirectory.dir("frontend")
val frontendOutput = layout.buildDirectory.dir("frontend/dist")
val frontendAssetManifest = layout.buildDirectory.file("frontend/asset-manifest.json")
val frontendResources = layout.buildDirectory.dir("generated/frontend-resources")
val frontendNodeHome = providers.gradleProperty("frontendNodeHome")
val frontendApplicationVersion = project.version.toString()

fun Exec.frontendNpm(vararg arguments: String) {
    workingDir(frontendDirectory)
    doFirst {
        val nodeHome = frontendNodeHome.orNull?.let { configured ->
            val homePath = Path.of(configured)
            require(homePath.isAbsolute && Files.isExecutable(homePath.resolve("bin/node")) &&
                Files.isRegularFile(homePath.resolve("bin/npm"))) {
                "-PfrontendNodeHome must name an absolute pinned Node installation with bin/node and bin/npm; see frontend/README.md"
            }
            homePath
        }
        if (nodeHome != null) {
            environment("PATH", "${nodeHome.resolve("bin")}${File.pathSeparator}${System.getenv("PATH").orEmpty()}")
        }
        commandLine(nodeHome?.resolve("bin/npm")?.toString() ?: "npm", *arguments)
    }
}

val verifyFrontendToolchain = tasks.register<Exec>("verifyFrontendToolchain") {
    group = "verification"
    description = "Checks the exact frontend Node/npm pins before install or build"
    inputs.files(frontendDirectory.file("package.json"), layout.projectDirectory.file(".node-version"))
    inputs.property("frontendNodeHome", frontendNodeHome.orElse("PATH"))
    frontendNpm("run", "toolchain")
}

val frontendInstall = tasks.register<Exec>("frontendInstall") {
    group = "build"
    description = "Installs the locked build-only frontend dependencies without package lifecycle scripts"
    dependsOn(verifyFrontendToolchain)
    inputs.files(frontendDirectory.file("package.json"), frontendDirectory.file("package-lock.json"))
    inputs.files(fileTree(frontendDirectory) { include(".npmrc", "scripts/check-toolchain.mjs") })
    inputs.property("frontendNodeHome", frontendNodeHome.orElse("PATH"))
    outputs.dir(frontendDirectory.dir("node_modules"))
    frontendNpm("ci", "--ignore-scripts", "--no-audit", "--no-fund")
}

val frontendBuild = tasks.register<Exec>("frontendBuild") {
    group = "build"
    description = "Type-checks, lints and builds the pinned Preact application from current frontend inputs"
    dependsOn(frontendInstall)
    inputs.files(fileTree(frontendDirectory) {
        include("src/**", "tests/**", "dev/**", "public/**", "scripts/**", "index.html", "*config.*", "package*.json", ".npmrc")
        exclude("node_modules/**")
    })
    inputs.files(layout.projectDirectory.file("scripts/generate-web-api.mjs"),
        layout.projectDirectory.file("contracts/web/v1/contract.schema.json"))
    inputs.property("frontendNodeHome", frontendNodeHome.orElse("PATH"))
    outputs.dir(frontendOutput)
    outputs.files(layout.buildDirectory.file("frontend/bundle-report.json"),
        layout.buildDirectory.file("frontend/bundle-composition.json"))
    frontendNpm("run", "build")
}

// Reject frontend validation failures before Kotlin work when both already belong to the graph.
listOf("compileKotlin", "compileTestKotlin").forEach { taskName ->
    tasks.named(taskName) { mustRunAfter(frontendBuild) }
}

val generateFrontendAssetManifest = tasks.register<Exec>("generateFrontendAssetManifest") {
    group = "build"
    description = "Inventories every emitted UI resource and binds its exact bytes to the application version"
    dependsOn(frontendBuild)
    inputs.dir(frontendOutput)
    inputs.file(layout.projectDirectory.file("scripts/web-asset-manifest.mjs"))
    inputs.property("applicationVersion", frontendApplicationVersion)
    outputs.file(frontendAssetManifest)
    doFirst {
        commandLine(
            frontendNodeHome.orNull?.let { "$it/bin/node" } ?: "node",
            layout.projectDirectory.file("scripts/web-asset-manifest.mjs").asFile.absolutePath,
            frontendOutput.get().asFile.absolutePath,
            frontendApplicationVersion,
            "--write",
            frontendAssetManifest.get().asFile.absolutePath,
        )
    }
}

val verifyFrontendAssets = tasks.register<Exec>("verifyFrontendAssets") {
    group = "verification"
    description = "Rejects incomplete, stale or changed UI resource inventories before packaging"
    dependsOn(generateFrontendAssetManifest)
    doFirst {
        commandLine(
            frontendNodeHome.orNull?.let { "$it/bin/node" } ?: "node",
            layout.projectDirectory.file("scripts/web-asset-manifest.mjs").asFile.absolutePath,
            frontendOutput.get().asFile.absolutePath,
            frontendApplicationVersion,
            "--verify",
            frontendAssetManifest.get().asFile.absolutePath,
        )
    }
}

val stageFrontend = tasks.register<Sync>("stageFrontend") {
    group = "build"
    description = "Stages only the current UI asset closure into its reserved classpath namespace"
    dependsOn(verifyFrontendAssets)
    from(frontendOutput) { into("decompengine/web/ui") }
    from(frontendAssetManifest) { into("decompengine/web/ui") }
    into(frontendResources)
    duplicatesStrategy = DuplicatesStrategy.FAIL
}

sourceSets.main { resources.srcDir(stageFrontend) }

// Offline synthetic class DATA only: keep application/test outputs and native oracles off this classpath.
val snapshotCapsuleAuditAsm by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
    isTransitive = false
}
dependencies {
    add(snapshotCapsuleAuditAsm.name, "org.jetbrains.kotlin:kotlin-compiler-embeddable:2.4.0")
}
val snapshotCapsuleAuditData = sourceSets.create("snapshotCapsuleAuditData") {
    java.setSrcDirs(listOf("src/snapshotCapsuleAuditData/java"))
    compileClasspath = files(snapshotCapsuleAuditAsm)
    runtimeClasspath = output + compileClasspath
}
val verifySnapshotCapsuleAuditAsm = tasks.register("verifySnapshotCapsuleAuditAsm") {
    group = "verification"
    description = "Checks the exact shaded ASM artifact before isolated class-data compilation or execution"
    inputs.files(snapshotCapsuleAuditAsm)
    doLast {
        val jar = snapshotCapsuleAuditAsm.singleFile
        check(jar.name == "kotlin-compiler-embeddable-2.4.0.jar" && jar.length() == 60_351_320L) {
            "snapshot capsule fixture ASM artifact differs"
        }
        val digest = MessageDigest.getInstance("SHA-256")
        jar.inputStream().use { input ->
            val buffer = ByteArray(65_536)
            var remaining = 60_351_320L
            while (remaining > 0) {
                val read = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                check(read > 0) { "snapshot capsule fixture ASM artifact is truncated" }
                digest.update(buffer, 0, read)
                remaining -= read
            }
            check(input.read() == -1) { "snapshot capsule fixture ASM artifact exceeds its bound" }
        }
        check(digest.digest().joinToString("") { "%02x".format(it) } ==
            "c2b25e8c1c93ec416ba4327f5e31eaec0f0c8847241b9353e294b8db9dce564f") {
            "snapshot capsule fixture ASM artifact checksum differs"
        }
    }
}
tasks.named<JavaCompile>(snapshotCapsuleAuditData.compileJavaTaskName) {
    dependsOn(verifySnapshotCapsuleAuditAsm)
    classpath = files(snapshotCapsuleAuditAsm)
    options.release.set(21)
    options.compilerArgs.add("-proc:none")
}
val snapshotCapsuleAuditDataTest = tasks.register<JavaExec>("snapshotCapsuleAuditDataTest") {
    group = "verification"
    description = "Runs all 115 synthetic class-data controls without application classes or native oracle execution"
    dependsOn(verifySnapshotCapsuleAuditAsm, tasks.named(snapshotCapsuleAuditData.classesTaskName))
    javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) })
    classpath = files(snapshotCapsuleAuditData.output.classesDirs, snapshotCapsuleAuditAsm)
    mainClass.set("SnapshotCapsuleAuditDataTest")
    maxHeapSize = "256m"
    timeout.set(Duration.ofMinutes(2))
    jvmArgs("-XX:-UsePerfData")
    doFirst {
        check(classpath.files == snapshotCapsuleAuditData.output.classesDirs.files + snapshotCapsuleAuditAsm.files) {
            "snapshot capsule fixture classpath differs"
        }
        check(temporaryDir.isDirectory || temporaryDir.mkdirs()) { "snapshot capsule fixture temporary directory unavailable" }
        systemProperty("java.io.tmpdir", temporaryDir.absolutePath)
        environment("TMPDIR", temporaryDir.absolutePath)
    }
}
// Refuse isolated data-fixture failures before expensive Kotlin compilation in the same graph.
listOf("compileKotlin", "compileTestKotlin").forEach { taskName ->
    tasks.named(taskName) { mustRunAfter(snapshotCapsuleAuditDataTest) }
}
tasks.processResources {
    duplicatesStrategy = DuplicatesStrategy.FAIL
    from(layout.projectDirectory.file("ghidra-bridge/src/main/java/ExportNativeCallsV1.java")) {
        into("ghidra_scripts")
    }
    // Copy does not provide Sync's deletion semantics. Remove only our generated
    // namespace so renamed chunks cannot survive in later JARs.
    doFirst {
        val previous = destinationDir.resolve("decompengine/web/ui")
        check(!previous.exists() || previous.deleteRecursively()) {
            "Could not remove the previous generated UI resources; refusing to package stale assets"
        }
    }
}
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

val testFrontendAssetManifest = tasks.register<Exec>("testFrontendAssetManifest") {
    group = "verification"
    description = "Checks split UI bundles and rejection of omitted, duplicate, stale or changed resources"
    dependsOn(verifyFrontendToolchain)
    inputs.files(layout.projectDirectory.file("scripts/web-asset-manifest.mjs"),
        layout.projectDirectory.file("scripts/web-asset-manifest.test.mjs"),
        layout.projectDirectory.file("frontend/scripts/bundle-report.mjs"))
    doFirst {
        commandLine(
            frontendNodeHome.orNull?.let { "$it/bin/node" } ?: "node",
            "--test", layout.projectDirectory.file("scripts/web-asset-manifest.test.mjs").asFile.absolutePath,
        )
    }
}

val packagedWebJava = javaToolchains.launcherFor {
    languageVersion.set(JavaLanguageVersion.of(21))
}
val verifyPackagedWeb = tasks.register<Exec>("verifyPackagedWeb") {
    group = "verification"
    description = "Launches relocated read-only ZIP/TAR distributions with Node absent from runtime PATH"
    dependsOn(tasks.named("distZip"), tasks.named("distTar"))
    inputs.file(layout.projectDirectory.file("scripts/check-packaged-web.py"))
    doFirst {
        environment("JAVA_HOME", packagedWebJava.get().metadata.installationPath.asFile.absolutePath)
        commandLine("python3", layout.projectDirectory.file("scripts/check-packaged-web.py").asFile.absolutePath)
    }
}

fun registerOracleJavaExecTask(
    taskName: String,
    taskDescription: String,
    entryPoint: String,
) = tasks.register<JavaExec>(taskName) {
    group = "oracle"
    description = taskDescription
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set(entryPoint)
}

/** Opt-in raw measurement uses the installed application, never the development classes. */
tasks.register<JavaExec>("llvmNativeRuntimeMeasurement") {
    group = "oracle"
    description = "Measures an unapproved raw runtime candidate; --args='[--listener-continuity] <oci-layout> <fixed-client> <empty-config> <private-socket> <fresh-output>'"
    dependsOn(tasks.named("installDist"))
    mainClass.set("decompengine.MainKt")
    maxHeapSize = "1g"
    val installedLib = layout.buildDirectory.dir("install/llm_bin_patch/lib")
    val applicationJarName = tasks.named<Jar>("jar").flatMap { it.archiveFileName }
    classpath = files(applicationJarName.map { name -> installedLib.get().file(name) }) + files(provider {
        installedLib.get().asFile.listFiles().orEmpty()
            .filter { it.isFile && it.extension == "jar" && it.name != applicationJarName.get() }
            .sortedBy { it.name }
    })
    doFirst {
        // JavaExec --args replaces configured arguments; keep the production command explicit.
        setArgs(listOf("llvm-native-runtime-measurement") + args)
    }
}

tasks.register<JavaExec>("generatedCRepairQualification") {
    group = "verification"
    description = "Runs the explicitly provisioned generated-C public-factory qualification driver"
    dependsOn("testClasses", "buildAcpGateHelper")
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("decompengine.project.GeneratedCRepairQualificationCli")
    doFirst {
        val action = requireNotNull(project.findProperty("generatedCQualificationAction") as? String)
        val output = requireNotNull(project.findProperty("generatedCQualificationOutput") as? String)
        args(action, output)
    }
}

registerOracleJavaExecTask(
    taskName = "verifyFullTreeScope",
    taskDescription = "Verifies the authenticated LLVM full-tree scope with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.fulltree.FullTreeScopeVerifierCli",
)

registerOracleJavaExecTask(
    taskName = "generateFullTreeInventory",
    taskDescription = "Generates the authenticated LLVM full-tree inventory with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.fulltree.FullTreeInventoryGeneratorCli",
)

registerOracleJavaExecTask(
    taskName = "generateFullTreeSourceInventory",
    taskDescription = "Generates the authenticated LLVM source inventory with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.fulltree.FullTreeSourceInventoryGeneratorCli",
)

registerOracleJavaExecTask(
    taskName = "generateFullTreePlanningInventory",
    taskDescription = "Generates the authenticated LLVM source-module planning inventory with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.fulltree.FullTreePlanningInventoryGeneratorCli",
)

registerOracleJavaExecTask(
    taskName = "generateFullTreeHeaderPlanReadiness",
    taskDescription = "Generates the incomplete authenticated A14 header-plan readiness envelope in Kotlin/JVM",
    entryPoint = "decompengine.oracle.fulltree.FullTreeHeaderPlanReadinessGeneratorCli",
)

registerOracleJavaExecTask(
    taskName = "generateFullTreeGeneratedFileInventory",
    taskDescription = "Validates an unreceipted A14 generated-file snapshot with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.fulltree.FullTreeGeneratedFileInventoryGeneratorCli",
)

registerOracleJavaExecTask(
    taskName = "fetchLlvmReleaseArtifacts",
    taskDescription = "Fetches and authenticates the hash-locked LLVM oracle release artifacts in Kotlin/JVM",
    entryPoint = "decompengine.oracle.provenance.LlvmReleaseArtifactFetcherCli",
)

registerOracleJavaExecTask(
    taskName = "fetchLlvmSourceArchive",
    taskDescription = "Fetches and authenticates the locked LLVM source archive in Kotlin/JVM",
    entryPoint = "decompengine.oracle.provenance.LlvmSourceArchiveFetcherCli",
)

registerOracleJavaExecTask(
    taskName = "verifyLlvmToolchainReproduction",
    taskDescription = "Verifies the stable LLVM toolchain recipe and rebuilt image identity in Kotlin/JVM",
    entryPoint = "decompengine.oracle.provenance.LlvmToolchainReproductionVerifierCli",
)

registerOracleJavaExecTask(
    taskName = "verifyLlvmOracleBuildRecord",
    taskDescription = "Verifies LLVM build-record origin and live tools after separate image reproduction authentication",
    entryPoint = "decompengine.oracle.provenance.LlvmBuildEnvironmentVerifierCli",
)

registerOracleJavaExecTask(
    taskName = "verifyLlvmOracleArtifacts",
    taskDescription = "Verifies the checked LLVM ELF artifact manifest with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.provenance.LlvmArtifactManifestVerifierCli",
)

registerOracleJavaExecTask(
    taskName = "generateLlvmFunctionRecoveryOracle",
    taskDescription = "Generates the authenticated LLVM function-recovery oracle with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.provenance.LlvmFunctionOracleGeneratorCli",
)

registerOracleJavaExecTask(
    taskName = "verifyLlvmBehaviorReferenceEvidence",
    taskDescription = "Authenticates checked LLVM behavior and diagnostic reference evidence in Kotlin/JVM",
    entryPoint = "decompengine.oracle.behavior.LlvmBehaviorReferenceEvidenceCli",
)

registerOracleJavaExecTask(
    taskName = "gccMetadataReference",
    taskDescription = "Stages or captures the fixed GCC metadata reference with explicit trusted deployment provisioning",
    entryPoint = "decompengine.oracle.gcc.GccMetadataReferenceCli",
)

registerOracleJavaExecTask(
    taskName = "verifyLlvmBehaviorQualificationTiers",
    taskDescription = "Authenticates bounded CI smoke and full LLVM behavior qualification tiers; --args='--event <github event> --tier <tier>'",
    entryPoint = "decompengine.oracle.behavior.LlvmBehaviorQualificationTiersCli",
)

registerOracleJavaExecTask(
    taskName = "generateLlvmBehaviorReferenceInputPlanV2",
    taskDescription = "Generates the Python-free LLVM behavior reference input plan with Kotlin/JVM authority",
    entryPoint = "decompengine.oracle.behavior.LlvmBehaviorReferenceInputPlanV2GeneratorCli",
).configure {
    args(layout.projectDirectory.file("oracle/llvm/22.1.6/behavior-reference-input-plan-v2.json").asFile.absolutePath)
}

registerOracleJavaExecTask(
    taskName = "generateLlvmBehaviorCandidateAcpLineageIndexV2",
    taskDescription = "Derives the immutable first-class ACP candidate lineage index from a verified archive",
    entryPoint = "decompengine.oracle.behavior.LlvmBehaviorCandidateAcpLineageIndexV2Cli",
).configure {
    doFirst {
        val archive = requireNotNull(project.findProperty("candidateArchive") as? String) {
            "-PcandidateArchive=<absolute archive path> is required"
        }
        val output = requireNotNull(project.findProperty("candidateLineageIndex") as? String) {
            "-PcandidateLineageIndex=<absolute candidate-acp-lineage-index-v2.json path> is required"
        }
        args(archive, output)
    }
}

val acpGateHelperSource = layout.projectDirectory.file("src/main/c/decomp_acp_gate_helper.c")
val acpGateHelperBinary = layout.buildDirectory.file("native/acp/decomp-acp-gate-helper")
val acpGateHelperChecksum = layout.buildDirectory.file("native/acp/decomp-acp-gate-helper.sha256")
val acpGateHelperCompiler = providers.gradleProperty("acpGateHelperCompiler").orElse("/usr/bin/cc")
val exportSupervisorSource = layout.projectDirectory.file("src/main/c/decomp_export_supervisor.c")
val exportSupervisorBinary = layout.buildDirectory.file("native/export/decomp-export-supervisor")
val exportSupervisorChecksum = layout.buildDirectory.file("native/export/decomp-export-supervisor.sha256")
val exportSupervisorReferenceDirectory = layout.buildDirectory.dir("native/export/export-supervisor")
val exportSupervisorCompiler = providers.gradleProperty("exportSupervisorCompiler").orElse("/usr/bin/cc")
val llvmBehaviorHelperSource = layout.projectDirectory.file("src/main/c/decomp_llvm_behavior_helper.c")
val llvmBehaviorHelperBinary = layout.buildDirectory.file("native/behavior/decomp-llvm-behavior-helper")
val llvmBehaviorHelperChecksum = layout.buildDirectory.file("native/behavior/decomp-llvm-behavior-helper.sha256")
val llvmBehaviorHelperCompiler = providers.gradleProperty("llvmBehaviorHelperCompiler").orElse("/usr/bin/cc")
val analysisIoHelperSource = layout.projectDirectory.file("src/main/c/decomp_analysis_io_helper.c")
val analysisIoHelperDirectory = layout.buildDirectory.dir("native/analysis")
val analysisIoHelperBinary = analysisIoHelperDirectory.map { it.file("decomp-analysis-io-helper") }
val analysisIoHelperChecksum = analysisIoHelperDirectory.map { it.file("decomp-analysis-io-helper.sha256") }
val analysisIoHelperMetadata = analysisIoHelperDirectory.map { it.dir("analysis-native-io") }
val analysisIoHelperCompiler = providers.gradleProperty("analysisIoHelperCompiler").orElse("/usr/bin/cc")
val llvmBehaviorHelperDirectory = layout.buildDirectory.dir("native/behavior")
val llvmBehaviorHelperSourceCopy = llvmBehaviorHelperDirectory.map { it.file("decomp_llvm_behavior_helper.c") }
val llvmBehaviorHelperBuildRecord = llvmBehaviorHelperDirectory.map { it.file("decomp-llvm-behavior-helper-build-v2.json") }
val llvmBehaviorHelperReference = llvmBehaviorHelperDirectory.map { it.file("llvm-behavior-native-helper-deployment-reference-v1.json") }
val llvmBehaviorHelperBootstrapResources = layout.buildDirectory.dir("generated/native-helper-bootstrap-resources")
val stageLlvmBehaviorHelperBootstrapResources = tasks.register<Sync>("stageLlvmBehaviorHelperBootstrapResources") {
    into(llvmBehaviorHelperBootstrapResources)
    duplicatesStrategy = DuplicatesStrategy.FAIL
    from(layout.projectDirectory.file("src/main/resources/oracle-native-libraries-v1.properties"))
}
val kotlinBootRuntimeDirectory = layout.buildDirectory.dir("oracle/gcc/kotlin-boot-runtime")
val oracleNativeLibraryDirectory = layout.buildDirectory.dir("native/oracle")
val oracleNativeLibraryPolicy = layout.projectDirectory.file("src/main/resources/oracle-native-libraries-v1.properties")
val stageOracleNativeLibraries = tasks.register("stageOracleNativeLibraries") {
    group = "build"
    description = "Stages hash-locked Linux x86-64 JNA and SQLite resources for noexec oracle scratch"
    inputs.file(oracleNativeLibraryPolicy)
    inputs.files(configurations.runtimeClasspath)
    outputs.dir(oracleNativeLibraryDirectory)
    doLast {
        val policy = Properties().apply { oracleNativeLibraryPolicy.asFile.inputStream().use(::load) }
        require(policy.getProperty("schemaVersion") == "1" && policy.getProperty("platform") == "linux-x86-64")
        val destination = oracleNativeLibraryDirectory.get().asFile.toPath()
        Files.createDirectories(destination)
        val posix = Files.getFileStore(destination).supportsFileAttributeView("posix")
        if (posix) Files.setPosixFilePermissions(destination, PosixFilePermissions.fromString("rwxr-xr-x"))
        listOf("jna", "sqlite").forEach { name ->
            val artifact = configurations.runtimeClasspath.get().single { it.name == policy.getProperty("$name.artifact") }
            require(sha256(artifact.toPath()) == policy.getProperty("$name.artifactSha256")) { "Oracle native dependency JAR changed: $name" }
            ZipFile(artifact).use { archive ->
                val resourceName = policy.getProperty("$name.resource")
                val entries = archive.entries().asSequence().filter { it.name == resourceName }.toList()
                require(entries.size == 1 && !entries.single().isDirectory) { "Oracle native JAR resource is missing or ambiguous: $name" }
                val entry = entries.single()
                val expectedBytes = policy.getProperty("$name.bytes").toLong()
                require(expectedBytes in 1..(16L * 1024 * 1024) && entry.size == expectedBytes)
                val bytes = archive.getInputStream(entry).use { it.readNBytes(expectedBytes.toInt() + 1) }
                require(bytes.size.toLong() == expectedBytes)
                val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { byte -> "%02x".format(byte) }
                require(digest == policy.getProperty("$name.sha256")) { "Oracle native resource digest changed: $name" }
                val output = Files.write(destination.resolve(policy.getProperty("$name.name")), bytes)
                if (posix) Files.setPosixFilePermissions(output, PosixFilePermissions.fromString("rw-r--r--"))
            }
        }
    }
}
val kotlinBootClasspathReference =
    layout.buildDirectory.file("generated/oracle/gcc/kotlin-boot-classpath-reference-v1.json")
val gccBundledGhidraReference =
    layout.buildDirectory.file("generated/oracle/gcc/gcc-bundled-ghidra-reference-v1.json")
val gccBundledGhidraDirectory = project(":ghidra-bridge").layout.buildDirectory.dir("bundle")
val llvmHostedWorkerClasspathReference =
    layout.buildDirectory.file(
        "generated/oracle/behavior/llvm-behavior-hosted-worker-classpath-reference-v1.json",
    )

class GhidraPublicationHooks(
    val onPublished: (String) -> Unit = {},
    val onDeleted: (String) -> Unit = {},
    val atomicMove: (Path, Path) -> Unit = { source, target ->
        Files.move(source, target, StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING)
    },
    val expectedOwner: UserPrincipal? = null,
)

// Per-file atomic publication; runtime inventory authentication rejects mixed generations.
fun publishGhidraBundle(staged: Path, installed: Path, hooks: GhidraPublicationHooks = GhidraPublicationHooks()) {
    val nofollow = LinkOption.NOFOLLOW_LINKS
    val timestamp = FileTime.fromMillis(315532800000L)
    val root = installed.toAbsolutePath().normalize()
    fun attributes(path: Path) = Files.readAttributes(path, PosixFileAttributes::class.java, nofollow)
    fun inventory(path: Path): Map<String, Path> {
        val result = sortedMapOf<String, Path>()
        Files.walk(path).use { paths -> paths.forEach { entry ->
            val attr = attributes(entry)
            require(attr.isDirectory || attr.isRegularFile) { "Unsafe bundle entry: $entry" }
            if (attr.isRegularFile) result[path.relativize(entry).toString()] = entry
        } }
        return result
    }
    require(attributes(staged).isDirectory)
    val stagedFiles = inventory(staged)
    val stagedDirectories = Files.walk(staged).use { paths ->
        paths.filter { attributes(it).isDirectory }.map { staged.relativize(it).toString() }.toList().toSet()
    }
    val manifestPath = staged.resolve("bundle.sha256")
    require(Files.size(manifestPath) <= 4 * 1024 * 1024)
    val manifest = Files.newInputStream(manifestPath, nofollow).use { it.readNBytes(4 * 1024 * 1024 + 1) }
    require(manifest.size <= 4 * 1024 * 1024)
    val records = sortedMapOf<String, String>()
    val manifestText = StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(manifest)).toString()
    manifestText.reader().buffered().readLines().forEach { line ->
        require(Regex("[0-9a-f]{64}  .+").matches(line)) { "Invalid manifest record" }
        val name = line.substring(66)
        require(name != "bundle.sha256" && !name.contains('\u0000') &&
            !Path.of(name).isAbsolute && name.split('/').all { it.isNotEmpty() && it != "." && it != ".." })
        require(records.put(name, line.substring(0, 64)) == null) { "Duplicate record" }
    }
    require(records.isNotEmpty() && stagedFiles.keys == records.keys + "bundle.sha256") { "Staged inventory mismatch" }
    val modes = records.mapValues { (_, _) -> emptySet<PosixFilePermission>() }.toMutableMap()
    records.forEach { (name, hash) ->
        require(sha256(staged.resolve(name)) == hash) { "Unauthenticated staged entry: $name" }
        // Match the distribution CopySpec's executable-access decision exactly.
        modes[name] = PosixFilePermissions.fromString(if (staged.resolve(name).toFile().canExecute())
            "rwxr-xr-x" else "rw-r--r--")
    }
    var ancestor: Path? = root
    while (ancestor != null) {
        if (Files.exists(ancestor, nofollow)) require(attributes(ancestor).isDirectory) { "Unsafe ancestor: $ancestor" }
        ancestor = ancestor.parent
    }
    val owner = hooks.expectedOwner ?: root.fileSystem.userPrincipalLookupService.lookupPrincipalByName(System.getProperty("user.name"))
    val old = if (Files.exists(root, nofollow)) inventory(root) else emptyMap()
    if (Files.exists(root, nofollow)) Files.walk(root).use { paths -> paths.forEach {
        require(attributes(it).owner() == owner) { "Unexpected bundle owner: $it" }
    } }
    (records.keys + "bundle.sha256").forEach { name ->
        val target = root.resolve(name)
        if (Files.exists(target, nofollow)) require(attributes(target).isRegularFile) { "File/directory conflict: $target" }
        var parent = target.parent
        while (parent != root) {
            if (Files.exists(parent, nofollow)) require(attributes(parent).isDirectory) { "File/directory conflict: $parent" }
            parent = parent.parent
        }
    }
    stagedDirectories.forEach { name ->
        val target = root.resolve(name)
        if (Files.exists(target, nofollow)) require(attributes(target).isDirectory) {
            "File/directory conflict: $target"
        }
    }
    fun syncDirectory(path: Path) { FileChannel.open(path, StandardOpenOption.READ).use { it.force(true) } }
    fun normalize(path: Path, mode: Set<PosixFilePermission>) {
        val attr = attributes(path)
        if (attr.permissions() != mode) Files.setPosixFilePermissions(path, mode)
        if (attr.lastModifiedTime() != timestamp) Files.setLastModifiedTime(path, timestamp)
    }
    Files.createDirectories(root)
    val directoryMode = PosixFilePermissions.fromString("rwxr-xr-x")
    stagedDirectories.forEach { name ->
        val target = root.resolve(name)
        Files.createDirectories(target)
        if (attributes(target).permissions() != directoryMode) Files.setPosixFilePermissions(target, directoryMode)
    }
    fun publish(name: String, hash: String, bytes: ByteArray? = null) {
        val target = root.resolve(name)
        val mode = modes[name] ?: PosixFilePermissions.fromString("rw-r--r--")
        if (Files.exists(target, nofollow) && sha256(target) == hash) {
            normalize(target, mode)
            return
        }
        Files.createDirectories(target.parent)
        val temp = Files.createTempFile(target.parent, ".ghidra-publication-", ".tmp")
        try {
            if (bytes != null) Files.write(temp, bytes) else {
                require(attributes(staged.resolve(name)).isRegularFile)
                Files.newInputStream(staged.resolve(name), nofollow).use { input ->
                    Files.newOutputStream(temp).use { output -> input.copyTo(output) }
                }
                require(sha256(staged.resolve(name)) == hash) { "Staged entry changed: $name" }
            }
            require(sha256(temp) == hash) { "Copied entry changed: $name" }
            normalize(temp, mode)
            FileChannel.open(temp, StandardOpenOption.WRITE).use { it.force(true) }
            hooks.atomicMove(temp, target)
            syncDirectory(target.parent)
            hooks.onPublished(name)
        } finally { Files.deleteIfExists(temp) }
    }
    records.forEach { (name, hash) -> publish(name, hash) }
    val manifestHash = MessageDigest.getInstance("SHA-256").digest(manifest).joinToString("") { "%02x".format(it) }
    publish("bundle.sha256", manifestHash, manifest)
    old.filterKeys { it !in records && it != "bundle.sha256" }.forEach { (name, path) ->
        require(attributes(path).isRegularFile && attributes(path).owner() == owner)
        Files.delete(path); syncDirectory(path.parent); hooks.onDeleted(name)
    }
    Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { path ->
        if (path != root && attributes(path).isDirectory && root.relativize(path).toString() !in stagedDirectories) {
            val empty = Files.newDirectoryStream(path).use { !it.iterator().hasNext() }
            if (empty) { Files.delete(path); syncDirectory(path.parent) }
        }
    } }
    val expected = records + ("bundle.sha256" to manifestHash)
    require(inventory(root).keys == expected.keys)
    require(Files.walk(root).use { paths ->
        paths.filter { attributes(it).isDirectory }.map { root.relativize(it).toString() }.toList().toSet()
    } == stagedDirectories) { "Installed bundle directory inventory differs" }
    expected.forEach { (name, hash) ->
        val path = root.resolve(name)
        require(sha256(path) == hash && attributes(path).permissions() ==
            (modes[name] ?: PosixFilePermissions.fromString("rw-r--r--")) && attributes(path).lastModifiedTime() == timestamp)
    }
}

fun sha256(path: java.nio.file.Path): String {
    val digest = MessageDigest.getInstance("SHA-256")
    val buffer = ByteArray(1024 * 1024)
    Files.newInputStream(path).use { input ->
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            if (read > 0) digest.update(buffer, 0, read)
        }
    }
    return digest.digest().joinToString("") { byte -> "%02x".format(byte) }
}

fun littleEndianUnsignedShort(bytes: ByteArray, offset: Int): Int =
    (bytes[offset].toInt() and 0xff) or ((bytes[offset + 1].toInt() and 0xff) shl 8)

fun littleEndianUnsignedInt(bytes: ByteArray, offset: Int): Long =
    (bytes[offset].toLong() and 0xffL) or
        ((bytes[offset + 1].toLong() and 0xffL) shl 8) or
        ((bytes[offset + 2].toLong() and 0xffL) shl 16) or
        ((bytes[offset + 3].toLong() and 0xffL) shl 24)

fun readChannelRange(
    channel: java.nio.channels.SeekableByteChannel,
    position: Long,
    length: Int,
    label: String,
): ByteArray {
    val bytes = ByteArray(length)
    channel.position(position)
    val buffer = ByteBuffer.wrap(bytes)
    while (buffer.hasRemaining()) require(channel.read(buffer) > 0) { "$label ended during bounded reading" }
    return bytes
}

fun requireClassicZipExtraFields(extra: ByteArray, path: java.nio.file.Path) {
    var cursor = 0
    while (cursor < extra.size) {
        require(extra.size - cursor >= 4) { "JAR has a truncated ZIP extra field: $path" }
        val identifier = littleEndianUnsignedShort(extra, cursor)
        val valueBytes = littleEndianUnsignedShort(extra, cursor + 2)
        val next = Math.addExact(cursor, Math.addExact(4, valueBytes))
        require(next <= extra.size) { "JAR has a truncated ZIP extra field: $path" }
        require(identifier != 0x0001) { "JAR contains ZIP64 metadata: $path" }
        cursor = next
    }
}

fun scanClassicCentralDirectory(
    path: java.nio.file.Path,
    centralOffset: Long,
    centralBytes: Long,
    remainingEntries: Int,
): Int = Files.newByteChannel(path).use { channel ->
    val centralEnd = Math.addExact(centralOffset, centralBytes)
    var cursor = centralOffset
    var count = 0
    while (cursor < centralEnd) {
        require(centralEnd - cursor >= 46L) { "JAR has a truncated central-directory record: $path" }
        val header = readChannelRange(channel, cursor, 46, "JAR central-directory header: $path")
        require(littleEndianUnsignedInt(header, 0) == 0x02014b50L) {
            "JAR has an invalid central-directory signature: $path"
        }
        val compressedBytes = littleEndianUnsignedInt(header, 20)
        val uncompressedBytes = littleEndianUnsignedInt(header, 24)
        val nameBytes = littleEndianUnsignedShort(header, 28)
        val extraBytes = littleEndianUnsignedShort(header, 30)
        val commentBytes = littleEndianUnsignedShort(header, 32)
        val startDisk = littleEndianUnsignedShort(header, 34)
        val localHeaderOffset = littleEndianUnsignedInt(header, 42)
        require(
            nameBytes > 0 && startDisk == 0 && compressedBytes != 0xffff_ffffL &&
                uncompressedBytes != 0xffff_ffffL && localHeaderOffset != 0xffff_ffffL &&
                localHeaderOffset < centralOffset,
        ) { "JAR contains a non-classic central-directory record: $path" }
        val recordBytes = Math.addExact(
            46L,
            Math.addExact(nameBytes.toLong(), Math.addExact(extraBytes.toLong(), commentBytes.toLong())),
        )
        val next = Math.addExact(cursor, recordBytes)
        require(next <= centralEnd) { "JAR has a truncated central-directory record: $path" }
        if (extraBytes > 0) {
            val extra = readChannelRange(
                channel,
                cursor + 46L + nameBytes,
                extraBytes,
                "JAR central-directory extra fields: $path",
            )
            requireClassicZipExtraFields(extra, path)
        }
        require(count < 100_000 && count < remainingEntries) {
            "JAR exceeds its central-directory entry bound: $path"
        }
        count += 1
        cursor = next
    }
    require(cursor == centralEnd && count > 0) { "JAR has an invalid central-directory extent: $path" }
    count
}

fun preflightClassicJar(path: java.nio.file.Path, remainingEntries: Int): Int {
    val fileBytes = Files.size(path)
    require(fileBytes >= 22L && remainingEntries > 0) { "JAR lacks a bounded classic ZIP directory: $path" }
    val tailBytes = minOf(fileBytes, 65_557L).toInt()
    val tailOffset = fileBytes - tailBytes
    val tail = ByteArray(tailBytes)
    Files.newByteChannel(path).use { channel ->
        channel.position(tailOffset)
        val buffer = ByteBuffer.wrap(tail)
        while (buffer.hasRemaining()) require(channel.read(buffer) > 0) { "JAR ended during ZIP preflight: $path" }
    }
    var endOffset = -1
    for (candidate in tail.size - 22 downTo 0) {
        if (littleEndianUnsignedInt(tail, candidate) != 0x06054b50L) continue
        val commentBytes = littleEndianUnsignedShort(tail, candidate + 20)
        if (candidate + 22 + commentBytes == tail.size) {
            endOffset = candidate
            break
        }
    }
    require(endOffset >= 0) { "JAR lacks a bounded classic ZIP end: $path" }
    val absoluteEndOffset = tailOffset + endOffset
    if (absoluteEndOffset >= 20L) {
        val locator = ByteArray(20)
        Files.newByteChannel(path).use { channel ->
            channel.position(absoluteEndOffset - 20L)
            val buffer = ByteBuffer.wrap(locator)
            while (buffer.hasRemaining()) require(channel.read(buffer) > 0) {
                "JAR ended during ZIP64 locator preflight: $path"
            }
        }
        require(littleEndianUnsignedInt(locator, 0) != 0x07064b50L) {
            "JAR contains a ZIP64 end locator: $path"
        }
    }
    val disk = littleEndianUnsignedShort(tail, endOffset + 4)
    val centralDisk = littleEndianUnsignedShort(tail, endOffset + 6)
    val diskEntries = littleEndianUnsignedShort(tail, endOffset + 8)
    val totalEntries = littleEndianUnsignedShort(tail, endOffset + 10)
    val centralBytes = littleEndianUnsignedInt(tail, endOffset + 12)
    val centralOffset = littleEndianUnsignedInt(tail, endOffset + 16)
    require(
        disk == 0 && centralDisk == 0 && diskEntries == totalEntries && totalEntries != 0xffff &&
            centralBytes != 0xffff_ffffL && centralOffset != 0xffff_ffffL,
    ) { "JAR requires unsupported ZIP64 or split ZIP: $path" }
    require(
        totalEntries in 1..minOf(100_000, remainingEntries) &&
            centralBytes in 1L..(64L * 1024L * 1024L) &&
            centralOffset + centralBytes == absoluteEndOffset,
    ) { "JAR exceeds its canonical central-directory bound: $path" }
    val scannedEntries = scanClassicCentralDirectory(path, centralOffset, centralBytes, remainingEntries)
    require(scannedEntries == diskEntries && scannedEntries == totalEntries) {
        "JAR central-directory count differs from its ZIP end: $path"
    }
    return scannedEntries
}

fun canonicalJsonString(value: String): String = buildString {
    append('"')
    value.forEach { character ->
        when (character) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\b' -> append("\\b")
            '\u000c' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (character.code < 0x20) {
                append("\\u")
                append(character.code.toString(16).padStart(4, '0'))
            } else {
                append(character)
            }
        }
    }
    append('"')
}

val stageKotlinBootRuntime = tasks.register<Sync>("stageKotlinBootRuntime") {
    group = "distribution"
    description = "Stages the exact deployment-owned JVM closure for the Kotlin BOOT keeper"
    dependsOn(tasks.named("jar"))
    duplicatesStrategy = DuplicatesStrategy.FAIL
    into(kotlinBootRuntimeDirectory)
    from(tasks.named("jar"))
    from(configurations.runtimeClasspath)
}

val generateKotlinBootClasspathReference = tasks.register("generateKotlinBootClasspathReference") {
    group = "distribution"
    description = "Generates the external digest reference for the Kotlin BOOT keeper JVM closure"
    dependsOn(stageKotlinBootRuntime)
    inputs.dir(kotlinBootRuntimeDirectory)
    outputs.file(kotlinBootClasspathReference)

    doLast {
        val runtimeRoot = kotlinBootRuntimeDirectory.get().asFile.toPath()
        val mainName = tasks.named<Jar>("jar").get().archiveFile.get().asFile.name
        val dependencyNames = configurations.runtimeClasspath.get().files.map { it.name }.sorted()
        val names = listOf(mainName) + dependencyNames
        require(names.size in 1..512 && names.toSet().size == names.size) {
            "Kotlin BOOT runtime closure has duplicate or excessive logical JAR names"
        }
        require(names.all { it.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,250}\\.jar")) }) {
            "Kotlin BOOT runtime closure contains an unsafe logical JAR name"
        }
        val stagedNames = Files.list(runtimeRoot).use { stream ->
            stream.map { it.fileName.toString() }.sorted().toList()
        }
        require(stagedNames == names.sorted()) {
            "staged Kotlin BOOT runtime differs from the exact reference input set"
        }
        var totalBytes = 0L
        var keeperClasses = 0
        val entries = names.map { name ->
            val path = runtimeRoot.resolve(name)
            require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                "Kotlin BOOT runtime entry is not a regular JAR: $name"
            }
            val bytes = Files.size(path)
            require(bytes in 1L..(1024L * 1024L * 1024L)) {
                "Kotlin BOOT runtime JAR exceeds its per-entry bound: $name"
            }
            totalBytes = Math.addExact(totalBytes, bytes)
            require(totalBytes <= 2L * 1024L * 1024L * 1024L) {
                "Kotlin BOOT runtime closure exceeds its aggregate bound"
            }
            JarFile(path.toFile(), true).use { jar ->
                require(jar.manifest?.mainAttributes?.getValue(Attributes.Name.CLASS_PATH) == null) {
                    "Kotlin BOOT runtime JAR contains a manifest Class-Path: $name"
                }
                require(jar.getJarEntry("META-INF/INDEX.LIST") == null) {
                    "Kotlin BOOT runtime JAR contains a class-path index: $name"
                }
                keeperClasses += jar.entries().asSequence().count {
                    !it.isDirectory &&
                        it.name == "decompengine/oracle/fulltree/KotlinSystemdCgroupBootKeeper.class"
                }
            }
            Triple(name, bytes, sha256(path))
        }
        require(keeperClasses == 1) {
            "Kotlin BOOT keeper class must occur exactly once in the deployment closure"
        }
        val encodedEntries = entries.joinToString(",\n", prefix = "[\n", postfix = "\n  ]") {
            (name, bytes, digest) ->
            "    {\n" +
                "      \"bytes\": $bytes,\n" +
                "      \"logicalName\": ${canonicalJsonString(name)},\n" +
                "      \"sha256\": \"$digest\"\n" +
                "    }"
        }
        val unsigned =
            "{\n" +
                "  \"entries\": $encodedEntries,\n" +
                "  \"provider\": \"gcc-kotlin-boot-deployment-classpath-reference-v1\",\n" +
                "  \"schemaVersion\": 1\n" +
                "}\n"
        val closureSha256 = MessageDigest.getInstance("SHA-256")
            .digest(unsigned.toByteArray(Charsets.UTF_8))
            .joinToString("") { byte -> "%02x".format(byte) }
        val reference =
            "{\n" +
                "  \"closureSha256\": \"$closureSha256\",\n" +
                "  \"entries\": $encodedEntries,\n" +
                "  \"provider\": \"gcc-kotlin-boot-deployment-classpath-reference-v1\",\n" +
                "  \"schemaVersion\": 1\n" +
                "}\n"
        val output = kotlinBootClasspathReference.get().asFile.toPath()
        Files.createDirectories(output.parent)
        Files.writeString(output, reference)
    }
}

val generateGccBundledGhidraReference = tasks.register("generateGccBundledGhidraReference") {
    group = "distribution"
    description = "Generates the independent deployment reference for the complete bundled Ghidra runtime"
    dependsOn(":ghidra-bridge:stageBundle", tasks.named("jar"))
    inputs.dir(gccBundledGhidraDirectory)
    inputs.file(tasks.named<Jar>("jar").flatMap { it.archiveFile })
    inputs.file(layout.projectDirectory.file("ghidra-bridge/src/main/java/ExportNativeCallsV1.java"))
    outputs.file(gccBundledGhidraReference)

    doLast {
        val maximumReferenceBytes = 8 * 1024 * 1024
        val maximumFileBytes = 128L * 1024 * 1024
        val maximumAggregateBytes = 2L * 1024 * 1024 * 1024
        fun fileDigest(path: java.nio.file.Path, expectedBytes: Long): String {
            val digest = MessageDigest.getInstance("SHA-256")
            Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                val buffer = ByteArray(65536)
                var observed = 0L
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    observed = Math.addExact(observed, count.toLong())
                    require(observed <= expectedBytes) { "Bundled Ghidra file grew while generating its reference: $path" }
                    digest.update(buffer, 0, count)
                }
                require(observed == expectedBytes) { "Bundled Ghidra file changed size while generating its reference: $path" }
            }
            return digest.digest().joinToString("") { byte -> "%02x".format(byte) }
        }
        val root = gccBundledGhidraDirectory.get().asFile.toPath().toAbsolutePath().normalize()
        require(Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS) && root.toRealPath() == root) {
            "Bundled Ghidra reference requires a canonical staged directory"
        }
        val paths = Files.walk(root, 33).use { stream -> stream.limit(20_002L).toList() }
        require(paths.size in 2..20_001) { "Bundled Ghidra reference exceeds its entry bound" }
        var aggregateBytes = 0L
        val entries = paths.filter { it != root }.map { path ->
            val relative = root.relativize(path)
            val name = relative.joinToString("/")
            val encodedName = name.toByteArray(Charsets.UTF_8)
            require(relative.nameCount in 1..32 && encodedName.size in 1..4096 &&
                encodedName.toString(Charsets.UTF_8) == name &&
                name.none { it.code < 32 || it.code == 127 || it == ':' || it == '\\' } &&
                relative.all { component ->
                    val text = component.toString()
                    text.isNotBlank() && text != "." && text != ".." && text.toByteArray(Charsets.UTF_8).size <= 255
                }
            ) { "Bundled Ghidra reference contains an unsafe or excessive relative path: $name" }
            val attributes = Files.readAttributes(
                path,
                BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS,
            )
            require(!attributes.isSymbolicLink && (attributes.isDirectory || attributes.isRegularFile)) {
                "Bundled Ghidra reference contains a linked or special entry: $name"
            }
            if (attributes.isDirectory) {
                mapOf<String, Any>("kind" to "directory", "mode" to 0x1ed, "path" to name)
            } else {
                val bytes = attributes.size()
                require(bytes in 0L..maximumFileBytes) { "Bundled Ghidra file exceeds its byte bound: $name" }
                aggregateBytes = Math.addExact(aggregateBytes, bytes)
                require(aggregateBytes <= maximumAggregateBytes) {
                    "Bundled Ghidra reference exceeds its aggregate byte bound"
                }
                mapOf<String, Any>(
                    "bytes" to bytes,
                    "kind" to "file",
                    "mode" to if (path.toFile().canExecute()) 0x1ed else 0x1a4,
                    "path" to name,
                    "sha256" to fileDigest(path, bytes),
                )
            }
        }.sortedBy { it.getValue("path") as String }
        val byPath = entries.associateBy { it.getValue("path") as String }
        require(byPath.size == entries.size) { "Bundled Ghidra reference repeats a relative path" }
        val bridge = "decomp-ghidra-bridge.jar"
        val guard = "scripts/RunBundledExports.class"
        listOf(bridge, guard, "bundle.sha256").forEach { name ->
            val entry = byPath[name]
            require(entry != null && entry["kind"] == "file" && (entry["bytes"] as Long) > 0L) {
                "Bundled Ghidra reference omits required application runtime bytes: $name"
            }
        }
        val classPath = listOf(bridge) + entries.filter { entry ->
            val name = entry.getValue("path") as String
            entry["kind"] == "file" && name.startsWith("ghidra_12.1.3_PUBLIC/Ghidra/") &&
                name.substringBeforeLast('/').substringAfterLast('/') == "lib" && name.endsWith(".jar")
        }.map { it.getValue("path") as String }
        require(classPath.size in 2..512 && classPath.toSet().size == classPath.size &&
            classPath.all { (byPath.getValue(it).getValue("bytes") as Long) > 0L }
        ) { "Bundled Ghidra reference has an invalid ordered classpath" }
        val resourcePath = "ghidra_scripts/ExportProgramModel.java"
        val applicationJar = tasks.named<Jar>("jar").get().archiveFile.get().asFile
        val exporterBytes = JarFile(applicationJar, false).use { jar ->
            val resources = jar.entries().asSequence().filter { it.name == resourcePath }.take(2).toList()
            require(resources.size == 1 && !resources.single().isDirectory &&
                resources.single().size in 1L..(4L * 1024 * 1024)
            ) { "Application JAR has a missing, duplicate or excessive Ghidra exporter resource" }
            jar.getInputStream(resources.single()).use { input ->
                input.readNBytes(4 * 1024 * 1024 + 1).also { content ->
                    require(content.size.toLong() == resources.single().size && content.size <= 4 * 1024 * 1024) {
                        "Application JAR exporter resource changed length"
                    }
                }
            }
        }
        val nativeCollectorResourcePath = "ghidra_scripts/ExportNativeCallsV1.java"
        val nativeCollectorClassPath = "scripts/ExportNativeCallsV1.class"
        val nativeCollectorEntry = byPath[nativeCollectorClassPath]
        require(nativeCollectorEntry != null && nativeCollectorEntry["kind"] == "file" &&
            (nativeCollectorEntry["bytes"] as Long) > 0L
        ) { "Bundled Ghidra reference omits the compiled native call collector" }
        val nativeCollectorBytes = JarFile(applicationJar, false).use { jar ->
            val resources = jar.entries().asSequence().filter { it.name == nativeCollectorResourcePath }.take(2).toList()
            require(resources.size == 1 && !resources.single().isDirectory &&
                resources.single().size in 1L..(4L * 1024 * 1024)
            ) { "Application JAR has a missing, duplicate or excessive native call collector resource" }
            jar.getInputStream(resources.single()).use { input ->
                input.readNBytes(4 * 1024 * 1024 + 1).also { content ->
                    require(content.size.toLong() == resources.single().size && content.size <= 4 * 1024 * 1024) {
                        "Application JAR native call collector resource changed length"
                    }
                }
            }
        }
        fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { byte -> "%02x".format(byte) }
        fun canonicalBytes(value: Map<String, Any>): ByteArray {
            val output = ByteArrayOutputStream()
            fun append(text: String) {
                val bytes = text.toByteArray(Charsets.UTF_8)
                require(output.size() <= maximumReferenceBytes - bytes.size) {
                    "Bundled Ghidra deployment reference exceeds its canonical byte bound"
                }
                output.write(bytes)
            }
            fun render(element: Any?, depth: Int) {
                require(depth <= 8) { "Bundled Ghidra deployment reference exceeds its JSON depth bound" }
                when (element) {
                    is Map<*, *> -> {
                        val keys = element.keys.map { it as String }.sorted()
                        append("{")
                        keys.forEachIndexed { index, key ->
                            append(if (index == 0) "\n" else ",\n")
                            append("  ".repeat(depth + 1) + canonicalJsonString(key) + ": ")
                            render(element[key], depth + 1)
                        }
                        if (keys.isNotEmpty()) append("\n" + "  ".repeat(depth))
                        append("}")
                    }
                    is List<*> -> {
                        append("[")
                        element.forEachIndexed { index, item ->
                            append(if (index == 0) "\n" else ",\n")
                            append("  ".repeat(depth + 1))
                            render(item, depth + 1)
                        }
                        if (element.isNotEmpty()) append("\n" + "  ".repeat(depth))
                        append("]")
                    }
                    is String -> append(canonicalJsonString(element))
                    is Int, is Long -> append(element.toString())
                    else -> error("Unsupported bundled Ghidra deployment reference value")
                }
            }
            render(value, 0)
            append("\n")
            return output.toByteArray()
        }
        val unsigned = mapOf<String, Any>(
            "archive" to mapOf(
                "bytes" to 569445154L,
                "sha256" to "93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54",
            ),
            "bridgePath" to bridge,
            "classPath" to classPath,
            "entries" to entries,
            "exportGuardPath" to guard,
            "exporter" to mapOf(
                "bytes" to exporterBytes.size.toLong(),
                "resourcePath" to "/$resourcePath",
                "sha256" to digest(exporterBytes),
            ),
            "ghidraRelease" to "PUBLIC",
            "ghidraVersion" to "12.1.3",
            "nativeCallCollector" to mapOf(
                "bytes" to nativeCollectorBytes.size.toLong(),
                "classPath" to nativeCollectorClassPath,
                "resourcePath" to "/$nativeCollectorResourcePath",
                "sha256" to digest(nativeCollectorBytes),
            ),
            "provider" to "gcc-bundled-ghidra-deployment-reference-v1",
            "rootMode" to 0x1ed,
            "schemaVersion" to 1,
        )
        val reference = canonicalBytes(unsigned + ("closureSha256" to digest(canonicalBytes(unsigned))))
        val output = gccBundledGhidraReference.get().asFile.toPath()
        Files.createDirectories(output.parent)
        Files.write(output, reference)
    }
}

val generateLlvmHostedWorkerClasspathReference = tasks.register("generateLlvmHostedWorkerClasspathReference") {
    group = "distribution"
    description = "Generates the deployment reference for the fixed LLVM hosted-worker JVM closure"
    dependsOn(stageKotlinBootRuntime)
    inputs.dir(kotlinBootRuntimeDirectory)
    outputs.file(llvmHostedWorkerClasspathReference)

    doLast {
        val runtimeRoot = kotlinBootRuntimeDirectory.get().asFile.toPath()
        val mainName = tasks.named<Jar>("jar").get().archiveFile.get().asFile.name
        val dependencyNames = configurations.runtimeClasspath.get().files.map { it.name }.sorted()
        val names = listOf(mainName) + dependencyNames
        require(names.size in 1..512 && names.toSet().size == names.size) {
            "LLVM hosted-worker runtime closure has duplicate or excessive logical JAR names"
        }
        require(names.all { it.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,250}\\.jar")) }) {
            "LLVM hosted-worker runtime closure contains an unsafe logical JAR name"
        }
        val stagedNames = Files.list(runtimeRoot).use { stream ->
            stream.map { it.fileName.toString() }.sorted().toList()
        }
        require(stagedNames == names.sorted()) {
            "staged LLVM hosted-worker runtime differs from the exact reference input set"
        }
        var totalBytes = 0L
        var workerMainClasses = 0
        var workerMainJarIndex = -1
        var totalJarEntries = 0
        val entries = names.mapIndexed { index, name ->
            val path = runtimeRoot.resolve(name)
            require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                "LLVM hosted-worker runtime entry is not a regular JAR: $name"
            }
            val bytes = Files.size(path)
            require(bytes in 1L..(1024L * 1024L * 1024L)) {
                "LLVM hosted-worker runtime JAR exceeds its per-entry bound: $name"
            }
            totalBytes = Math.addExact(totalBytes, bytes)
            require(totalBytes <= 2L * 1024L * 1024L * 1024L) {
                "LLVM hosted-worker runtime closure exceeds its aggregate bound"
            }
            val preflightEntries = preflightClassicJar(path, 500_000 - totalJarEntries)
            // The generated SHA sidecar owns byte authentication; disable implicit signature
            // verifier reads so only the explicitly bounded manifest is inflated here.
            JarFile(path.toFile(), false).use { jar ->
                require(jar.size() == preflightEntries) {
                    "LLVM hosted-worker runtime JAR central directory changed: $name"
                }
                totalJarEntries += preflightEntries
                val workerMain =
                    "decompengine/oracle/behavior/LlvmBehaviorHostedCleanBuildV2InnerWorkerMain.class"
                var visited = 0
                var manifestEntry: JarEntry? = null
                jar.entries().asSequence().forEach { entry ->
                    visited += 1
                    if (!entry.isDirectory && entry.name.equals(JarFile.MANIFEST_NAME, ignoreCase = true)) {
                        require(manifestEntry == null) {
                            "LLVM hosted-worker runtime JAR contains duplicate manifests: $name"
                        }
                        manifestEntry = entry
                    }
                    require(entry.isDirectory || !entry.name.equals("META-INF/INDEX.LIST", ignoreCase = true)) {
                        "LLVM hosted-worker runtime JAR contains a class-path index: $name"
                    }
                    if (!entry.isDirectory && entry.name == workerMain) {
                        workerMainClasses += 1
                        workerMainJarIndex = index
                    }
                    require(
                        entry.isDirectory ||
                            !Regex("META-INF/versions/[1-9][0-9]*/${Regex.escape(workerMain)}")
                                .matches(entry.name),
                    ) {
                        "LLVM hosted-worker runtime JAR contains a versioned worker main class: $name"
                    }
                }
                require(visited == preflightEntries) {
                    "LLVM hosted-worker runtime JAR central directory changed: $name"
                }
                manifestEntry?.let { entry ->
                    require(entry.size in 0L..(2L * 1024L * 1024L) &&
                        entry.compressedSize in 0L..(2L * 1024L * 1024L)
                    ) {
                        "LLVM hosted-worker runtime JAR manifest exceeds its byte bound: $name"
                    }
                    val manifestBytes = jar.getInputStream(entry).use { input ->
                        input.readNBytes(2 * 1024 * 1024 + 1)
                    }
                    require(manifestBytes.size.toLong() == entry.size && manifestBytes.size <= 2 * 1024 * 1024) {
                        "LLVM hosted-worker runtime JAR manifest changed length: $name"
                    }
                    require(Manifest(manifestBytes.inputStream()).mainAttributes
                        .getValue(Attributes.Name.CLASS_PATH) == null
                    ) {
                        "LLVM hosted-worker runtime JAR contains a manifest Class-Path: $name"
                    }
                }
            }
            Triple(name, bytes, sha256(path))
        }
        require(workerMainClasses == 1) {
            "LLVM hosted-worker main class must occur exactly once in the deployment closure"
        }
        require(workerMainJarIndex == 0) {
            "LLVM hosted-worker main class must occur in the first deployment JAR"
        }
        val encodedEntries = entries.joinToString(",\n", prefix = "[\n", postfix = "\n  ]") {
            (name, bytes, digest) ->
            "    {\n" +
                "      \"bytes\": $bytes,\n" +
                "      \"logicalName\": ${canonicalJsonString(name)},\n" +
                "      \"sha256\": \"$digest\"\n" +
                "    }"
        }
        val provider = "llvm-behavior-hosted-worker-deployment-classpath-reference-v1"
        val unsigned =
            "{\n" +
                "  \"entries\": $encodedEntries,\n" +
                "  \"provider\": \"$provider\",\n" +
                "  \"schemaVersion\": 1\n" +
                "}\n"
        val closureSha256 = MessageDigest.getInstance("SHA-256")
            .digest(unsigned.toByteArray(Charsets.UTF_8))
            .joinToString("") { byte -> "%02x".format(byte) }
        val reference =
            "{\n" +
                "  \"closureSha256\": \"$closureSha256\",\n" +
                "  \"entries\": $encodedEntries,\n" +
                "  \"provider\": \"$provider\",\n" +
                "  \"schemaVersion\": 1\n" +
                "}\n"
        val output = llvmHostedWorkerClasspathReference.get().asFile.toPath()
        Files.createDirectories(output.parent)
        Files.writeString(output, reference)
    }
}

fun validateAcpGateHelper(helper: Path, engine: groovy.lang.GroovyObject): Int {
    fun identity() = Files.readAttributes(helper, "unix:dev,ino,mode,size,lastModifiedTime,ctime", LinkOption.NOFOLLOW_LINKS)
    val before = identity()
    require(Files.isRegularFile(helper, LinkOption.NOFOLLOW_LINKS) &&
        ((before["mode"] as Int) and 0xfff) == 0x1ed &&
        Files.getPosixFilePermissions(helper, LinkOption.NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rwxr-xr-x")) {
        "ACP gate helper must be a regular executable with mode0755"
    }
    val helperSize = before["size"] as Long
    require(helperSize in 64L..(4L * 1024 * 1024)) {
        "ACP gate helper must be a bounded ELF64 executable"
    }
    val bytes = Files.newByteChannel(helper, setOf(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)).use { channel ->
        val buffer = ByteBuffer.allocate(helperSize.toInt() + 1)
        while (buffer.hasRemaining() && channel.read(buffer) != -1) { /* bounded read */ }
        require(buffer.position().toLong() == helperSize && channel.size() == helperSize && before == identity()) {
            "ACP gate-helper changed during bounded validation read"
        }
        buffer.array().copyOf(helperSize.toInt())
    }
    require(
        bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() &&
            bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte() &&
            bytes[4] == 2.toByte() && bytes[5] == 1.toByte(),
    ) { "ACP gate helper must be a little-endian ELF64 executable" }
    val elf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    val expectedMachine = when (System.getProperty("os.arch", "")) {
        "amd64", "x86_64" -> 62
        "aarch64" -> 183
        else -> error("unsupported ACP gate-helper architecture")
    }
    require(elf.getShort(18).toInt() and 0xffff == expectedMachine) {
        "ACP gate-helper architecture does not match the build host"
    }
    val programOffset = elf.getLong(32)
    val programEntrySize = elf.getShort(54).toInt() and 0xffff
    val programCount = elf.getShort(56).toInt() and 0xffff
    require(programOffset >= 0 && programEntrySize >= 56 && programCount > 0) {
        "ACP gate helper has an invalid ELF program-header table"
    }
    repeat(programCount) { index ->
        val offset = Math.addExact(
            programOffset,
            Math.multiplyExact(index.toLong(), programEntrySize.toLong()),
        )
        require(offset <= bytes.size.toLong() - programEntrySize) {
            "ACP gate-helper program headers exceed the artifact"
        }
        when (elf.getInt(offset.toInt())) {
            3 -> error("ACP gate helper must not contain PT_INTERP")
            2 -> {
                val dynamicOffset = elf.getLong(offset.toInt() + 8)
                val dynamicSize = elf.getLong(offset.toInt() + 32)
                require(
                    dynamicOffset >= 0 && dynamicSize >= 0 && dynamicSize % 16L == 0L &&
                        dynamicOffset <= bytes.size.toLong() - dynamicSize,
                ) { "ACP gate-helper dynamic table is malformed" }
                var cursor = dynamicOffset
                var terminated = false
                while (cursor < dynamicOffset + dynamicSize) {
                    when (elf.getLong(cursor.toInt())) {
                        0L -> {
                            terminated = true
                            break
                        }
                        1L -> error("ACP gate helper must not contain DT_NEEDED")
                    }
                    cursor += 16L
                }
                require(terminated) { "ACP gate-helper dynamic table is unterminated" }
            }
        }
    }
    // The build-only engine owns launch, bounded reap, every stream close and
    // interruption restoration. This is a stable-namespace pathname observation.
    engine.invokeMethod("validateProcess", arrayOf(helper, object : groovy.lang.Closure<Unit>(helper) {
        @Suppress("unused")
        fun doCall() {
            require(before == identity()) { "ACP gate helper changed during protocol validation" }
        }
    }))

    return 120
}

abstract class AcpCompilerExecution {
    @get:javax.inject.Inject
    abstract val operations: org.gradle.process.ExecOperations
}
val acpCompilerExecution = objects.newInstance(AcpCompilerExecution::class.java)

val acpPublicationSource = layout.projectDirectory.file("scripts/atomic-install-acp-publication.groovy")
val acpGateHelperFlags = listOf("-std=c11", "-O2", "-static", "-Wall", "-Wextra", "-Werror", "-Wl,--build-id=none")
val buildAcpGateHelper = tasks.register("buildAcpGateHelper") {
    group = "build"
    description = "Freshly compiles and atomically publishes the production static ACP gate helper"
    inputs.files(acpGateHelperSource, acpPublicationSource)
    inputs.property("compiler", acpGateHelperCompiler)
    inputs.property("hostArchitecture", providers.systemProperty("os.arch"))
    outputs.file(acpGateHelperBinary)
    // Compiler changes remain security-relevant: ALWAYS execute the resolved compiler.
    outputs.upToDateWhen { false }
    doLast {
        require("linux" in System.getProperty("os.name", "").lowercase() &&
            System.getProperty("os.arch", "") in setOf("amd64", "x86_64", "aarch64")) {
            "the production ACP gate helper supports only Linux x86-64 or aarch64"
        }
        val compiler = file(acpGateHelperCompiler.get()).toPath().toAbsolutePath().normalize().toRealPath()
        require(Files.isRegularFile(compiler, LinkOption.NOFOLLOW_LINKS) && Files.isExecutable(compiler)) {
            "ACP gate-helper compiler is not an executable regular file: $compiler"
        }
        // Resolve after clean, so compiler intermediates stay in the repository (#2008).
        val compilerTemporaryDirectory = temporaryDir
        check(compilerTemporaryDirectory.isDirectory || compilerTemporaryDirectory.mkdirs()) {
            "ACP gate-helper compiler temporary directory unavailable"
        }
        val engine = groovy.lang.GroovyShell().evaluate(acpPublicationSource.asFile) as groovy.lang.GroovyObject
        val config = mapOf(
            "output" to acpGateHelperBinary.get().asFile.toPath(),
            "scratch" to layout.buildDirectory.dir("acp-publication-private").get().asFile.toPath(),
            "compiler" to compiler, "source" to acpGateHelperSource.asFile.toPath(),
            "recipe" to rootProject.file("build.gradle.kts").toPath(),
            "publication" to acpPublicationSource.asFile.toPath(), "flags" to acpGateHelperFlags,
            "compile" to object : groovy.lang.Closure<Int>(this) {
                @Suppress("unused")
                fun doCall(arguments: List<String>): Int = acpCompilerExecution.operations.exec {
                    environment("TMPDIR", compilerTemporaryDirectory.absolutePath)
                    commandLine(arguments)
                    isIgnoreExitValue = true
                }.exitValue
            },
            "validate" to object : groovy.lang.Closure<Int>(this) {
                @Suppress("unused")
                fun doCall(path: Path): Int = validateAcpGateHelper(path, engine)
            },
        )
        val receipt = engine.invokeMethod("publish", arrayOf(config))
        extensions.extraProperties.set("atomicAcpPublicationReceipt", receipt)
    }
}

val buildExportSupervisor = tasks.register<Exec>("buildExportSupervisor") {
    group = "build"
    description = "Builds the static subreaper that owns each bundled Ghidra export worker tree"
    inputs.file(exportSupervisorSource)
    inputs.property("compiler", exportSupervisorCompiler)
    inputs.property("hostArchitecture", providers.systemProperty("os.arch"))
    outputs.file(exportSupervisorBinary)
    // A compiler upgrade is security-relevant but is not visible to Gradle's path-based inputs.
    outputs.upToDateWhen { false }

    doFirst {
        val osName = System.getProperty("os.name", "").lowercase()
        val architecture = System.getProperty("os.arch", "")
        require("linux" in osName && architecture in setOf("amd64", "x86_64", "aarch64")) {
            "the export supervisor supports only Linux x86-64 or aarch64"
        }
        val compiler = file(exportSupervisorCompiler.get()).toPath().toAbsolutePath().normalize().toRealPath()
        require(Files.isRegularFile(compiler, LinkOption.NOFOLLOW_LINKS) && Files.isExecutable(compiler)) {
            "export supervisor compiler is not an executable regular file: $compiler"
        }
        val output = exportSupervisorBinary.get().asFile.toPath()
        Files.createDirectories(output.parent)
        commandLine(compiler.toString(), "-std=c11", "-O2", "-static", "-no-pie", "-Wall", "-Wextra", "-Werror",
            "-Wl,--build-id=none", exportSupervisorSource.asFile.absolutePath, "-o", output.toString())
    }
    doLast {
        Files.setPosixFilePermissions(exportSupervisorBinary.get().asFile.toPath(), PosixFilePermissions.fromString("rwxr-xr-x"))
    }
}

val buildLlvmBehaviorHelper = tasks.register<JavaExec>("buildLlvmBehaviorHelper") {
    group = "build"
    description = "Runs the bounded Kotlin helper compiler owner and records actual deployment provenance"
    val kotlinCompilation = tasks.named<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>("compileKotlin")
    val javaCompilation = tasks.named<JavaCompile>("compileJava")
    dependsOn(kotlinCompilation, javaCompilation, stageLlvmBehaviorHelperBootstrapResources, stageOracleNativeLibraries)
    // Deliberately exclude SourceSet runtimeClasspath/classes/JAR and processed resources: those
    // must package this task's output later, and would make the resource-generation cycle circular.
    classpath = files(kotlinCompilation.flatMap { it.destinationDirectory },
        javaCompilation.flatMap { it.destinationDirectory }, llvmBehaviorHelperBootstrapResources,
        configurations.runtimeClasspath)
    mainClass.set("decompengine.oracle.behavior.LlvmBehaviorNativeHelperBuildV2Cli")
    inputs.file(llvmBehaviorHelperSource)
    inputs.property("compiler", llvmBehaviorHelperCompiler)
    inputs.property("hostArchitecture", providers.systemProperty("os.arch"))
    outputs.files(llvmBehaviorHelperBinary, llvmBehaviorHelperChecksum, llvmBehaviorHelperSourceCopy,
        llvmBehaviorHelperBuildRecord, llvmBehaviorHelperReference)
    // The compiler identity is security-relevant but is not represented by its configured path.
    outputs.upToDateWhen { false }

    doFirst {
        val osName = System.getProperty("os.name", "").lowercase()
        val architecture = System.getProperty("os.arch", "")
        require("linux" in osName && architecture in setOf("amd64", "x86_64")) {
            "the Kotlin LLVM behavior-helper producer requires the pinned Linux x86-64 oracle native profile"
        }
        val configuredCompiler = file(llvmBehaviorHelperCompiler.get()).toPath().toAbsolutePath().normalize()
        val compiler = configuredCompiler.toRealPath()
        require(Files.isRegularFile(compiler, LinkOption.NOFOLLOW_LINKS) && Files.isExecutable(compiler)) {
            "LLVM behavior-helper compiler is not an executable regular file: $compiler"
        }
        val output = llvmBehaviorHelperDirectory.get().asFile.toPath()
        val scratch = layout.buildDirectory.dir("native-helper-bootstrap-runtime").get().asFile.toPath()
        listOf(output, scratch.resolve("tmp"), scratch.resolve("home")).forEach { Files.createDirectories(it) }
        val nativeDirectory = oracleNativeLibraryDirectory.get().asFile.absolutePath
        jvmArgs("-XX:-UsePerfData", "-Djava.io.tmpdir=${scratch.resolve("tmp")}",
            "-Duser.home=${scratch.resolve("home")}", "-Djna.tmpdir=${scratch.resolve("tmp")}",
            "-Djna.nosys=true", "-Djna.nounpack=true", "-Djna.boot.library.path=$nativeDirectory")
        environment("HOME", scratch.resolve("home").toString())
        environment("TMPDIR", scratch.resolve("tmp").toString())
        setArgs(listOf(compiler.toString(), llvmBehaviorHelperSource.asFile.absolutePath, output.toString()))
    }
}

val buildAnalysisIoHelper = tasks.register<JavaExec>("buildAnalysisIoHelper") {
    group = "build"
    description = "Builds the fixed static analysis I/O endpoint and records its actual source/build tuple"
    val kotlinCompilation = tasks.named<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>("compileKotlin")
    val javaCompilation = tasks.named<JavaCompile>("compileJava")
    dependsOn(kotlinCompilation, javaCompilation, stageOracleNativeLibraries)
    // Explicit compiler destinations and dependency JARs avoid a resource-generation cycle.
    // No SourceSet runtimeClasspath, classes task, processed resources or application JAR.
    classpath = files(kotlinCompilation.flatMap { it.destinationDirectory },
        javaCompilation.flatMap { it.destinationDirectory }, configurations.runtimeClasspath)
    mainClass.set("decompengine.analysis.AnalysisIoHelperBuildV1Cli")
    inputs.file(analysisIoHelperSource)
    inputs.property("compiler", analysisIoHelperCompiler)
    inputs.property("hostArchitecture", providers.systemProperty("os.arch"))
    outputs.files(analysisIoHelperBinary, analysisIoHelperChecksum)
    outputs.dir(analysisIoHelperMetadata)
    outputs.upToDateWhen { false }
    doFirst {
        require(System.getProperty("os.name") == "Linux" &&
            System.getProperty("os.arch") in setOf("amd64", "x86_64")) {
            "analysis I/O helper production requires the pinned Linux x86-64 native bootstrap"
        }
        val compiler = file(analysisIoHelperCompiler.get()).toPath().toAbsolutePath().normalize().toRealPath()
        require(Files.isRegularFile(compiler, LinkOption.NOFOLLOW_LINKS) && Files.isExecutable(compiler))
        val output = analysisIoHelperDirectory.get().asFile.toPath()
        val scratch = layout.buildDirectory.dir("analysis-io-bootstrap-runtime").get().asFile.toPath()
        listOf(output, scratch.resolve("tmp"), scratch.resolve("home")).forEach { Files.createDirectories(it) }
        val nativeDirectory = oracleNativeLibraryDirectory.get().asFile.absolutePath
        jvmArgs("-XX:-UsePerfData", "-XX:+ErrorFileToStderr", "-XX:-CreateCoredumpOnCrash",
            "-XX:-DumpReplayDataOnError", "-Djava.io.tmpdir=${scratch.resolve("tmp")}",
            "-Duser.home=${scratch.resolve("home")}", "-Djna.tmpdir=${scratch.resolve("tmp")}",
            "-Djna.nosys=true", "-Djna.nounpack=true", "-Djna.boot.library.path=$nativeDirectory")
        listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS").forEach { environment.remove(it) }
        environment("HOME", scratch.resolve("home").toString())
        environment("TMPDIR", scratch.resolve("tmp").toString())
        environment("XDG_CACHE_HOME", scratch.resolve("cache").toString())
        setArgs(listOf(compiler.toString(), analysisIoHelperSource.asFile.absolutePath, output.toString()))
    }
}

val verifyAcpGateHelper = tasks.register("verifyAcpGateHelper") {
    group = "verification"
    description = "Verifies the packaged ACP gate helper's static ELF and fail-closed contract"
    dependsOn(buildAcpGateHelper)
    inputs.file(acpGateHelperBinary)
    doLast {
        val engine = groovy.lang.GroovyShell().evaluate(acpPublicationSource.asFile) as groovy.lang.GroovyObject
        val helper = acpGateHelperBinary.get().asFile.toPath()
        val receipt = buildAcpGateHelper.get().extensions.extraProperties.get("atomicAcpPublicationReceipt") as Map<*, *>
        engine.invokeMethod("consume", arrayOf(helper, receipt["final"], object : groovy.lang.Closure<Int>(this) {
            @Suppress("unused")
            fun doCall(observed: Map<*, *>): Int = validateAcpGateHelper(helper, engine)
        }))
    }
}

val verifyExportSupervisor = tasks.register("verifyExportSupervisor") {
    group = "verification"
    description = "Verifies the export supervisor's static ELF and that it starts no worker without a permit"
    dependsOn(buildExportSupervisor)
    inputs.file(exportSupervisorBinary)

    doLast {
        val helper = exportSupervisorBinary.get().asFile.toPath()
        requireStaticElfExecutable(helper, "export supervisor")
        fun probe(arguments: List<String>): Int {
            // Output is discarded, not read, so a stuck helper cannot outlast the timed wait below.
            val process = ProcessBuilder(listOf(helper.toString()) + arguments).also { it.environment().clear() }
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
            process.outputStream.close()
            val exited = process.waitFor(5, TimeUnit.SECONDS)
            if (!exited) {
                process.destroyForcibly()
                process.waitFor(2, TimeUnit.SECONDS)
            }
            require(exited) { "export supervisor did not exit on a closed control channel" }
            return process.exitValue()
        }
        require(probe(emptyList()) == 121) { "export supervisor accepted a missing worker" }
        require(probe(listOf("1001", "/bin/true")) == 121) { "export supervisor accepted an unbounded leftover grace" }
        require(probe(listOf("1000", "/bin/true")) == 120) { "export supervisor started a worker without its launch permit" }
    }
}

val verifyLlvmBehaviorHelper = tasks.register("verifyLlvmBehaviorHelper") {
    group = "verification"
    description = "Verifies the LLVM behavior helper's static ELF and fail-closed v2 contract"
    dependsOn(buildLlvmBehaviorHelper)
    inputs.file(llvmBehaviorHelperBinary)

    doLast {
        val helper = llvmBehaviorHelperBinary.get().asFile.toPath()
        val helperSize = Files.size(helper)
        require(helperSize in 64L..(4L * 1024L * 1024L)) {
            "LLVM behavior helper must be a bounded ELF64 executable"
        }
        val bytes = Files.readAllBytes(helper)
        require(
            bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() &&
                bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte() &&
                bytes[4] == 2.toByte() && bytes[5] == 1.toByte(),
        ) { "LLVM behavior helper must be a little-endian ELF64 executable" }
        val elf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val expectedMachine = when (System.getProperty("os.arch", "")) {
            "amd64", "x86_64" -> 62
            "aarch64" -> 183
            else -> error("unsupported LLVM behavior-helper architecture")
        }
        require(elf.getShort(18).toInt() and 0xffff == expectedMachine) {
            "LLVM behavior-helper architecture does not match the build host"
        }
        val programOffset = elf.getLong(32)
        val programEntrySize = elf.getShort(54).toInt() and 0xffff
        val programCount = elf.getShort(56).toInt() and 0xffff
        require(programOffset >= 0 && programEntrySize >= 56 && programCount > 0) {
            "LLVM behavior helper has an invalid ELF program-header table"
        }
        var executableLoads = 0
        var stackRecords = 0
        repeat(programCount) { index ->
            val offset = Math.addExact(
                programOffset,
                Math.multiplyExact(index.toLong(), programEntrySize.toLong()),
            )
            require(offset <= bytes.size.toLong() - programEntrySize) {
                "LLVM behavior-helper program headers exceed the artifact"
            }
            val kind = elf.getInt(offset.toInt())
            val flags = elf.getInt(offset.toInt() + 4)
            when (kind) {
                1 -> {
                    require(flags and 3 != 3) {
                        "LLVM behavior helper contains a writable executable segment"
                    }
                    if (flags and 1 != 0) executableLoads++
                }
                3 -> error("LLVM behavior helper must not contain PT_INTERP")
                2 -> {
                    val dynamicOffset = elf.getLong(offset.toInt() + 8)
                    val dynamicSize = elf.getLong(offset.toInt() + 32)
                    require(
                        dynamicOffset >= 0 && dynamicSize >= 0 && dynamicSize % 16L == 0L &&
                            dynamicOffset <= bytes.size.toLong() - dynamicSize,
                    ) { "LLVM behavior-helper dynamic table is malformed" }
                    var cursor = dynamicOffset
                    var terminated = false
                    while (cursor < dynamicOffset + dynamicSize) {
                        when (elf.getLong(cursor.toInt())) {
                            0L -> {
                                terminated = true
                                break
                            }
                            1L -> error("LLVM behavior helper must not contain DT_NEEDED")
                        }
                        cursor += 16L
                    }
                    require(terminated) { "LLVM behavior-helper dynamic table is unterminated" }
                }
                0x6474e551 -> {
                    stackRecords++
                    require(flags and 1 == 0) { "LLVM behavior helper requests an executable stack" }
                }
            }
        }
        require(executableLoads > 0 && stackRecords == 1) {
            "LLVM behavior helper lacks its executable load or unique non-executable stack declaration"
        }
        require(bytes.toString(Charsets.ISO_8859_1).contains("decomp-llvm-behavior-helper-v2")) {
            "LLVM behavior helper omits its closed v2 protocol marker"
        }
        val probe = ProcessBuilder(helper.toString()).also { builder ->
            builder.environment().clear()
        }.start()
        probe.outputStream.close()
        val exited = probe.waitFor(5, TimeUnit.SECONDS)
        if (!exited) {
            probe.destroyForcibly()
            probe.waitFor(2, TimeUnit.SECONDS)
        }
        require(exited && probe.exitValue() == 125) {
            "LLVM behavior helper did not fail closed on a missing protocol invocation"
        }
    }
}

val generateAcpGateHelperChecksum = tasks.register("generateAcpGateHelperChecksum") {
    group = "distribution"
    description = "Writes the content digest shipped with the production ACP gate helper"
    dependsOn(verifyAcpGateHelper)
    inputs.file(acpGateHelperBinary)
    outputs.file(acpGateHelperChecksum)

    doLast {
        val helper = acpGateHelperBinary.get().asFile.toPath()
        val engine = groovy.lang.GroovyShell().evaluate(acpPublicationSource.asFile) as groovy.lang.GroovyObject
        val receipt = buildAcpGateHelper.get().extensions.extraProperties.get("atomicAcpPublicationReceipt") as Map<*, *>
        // Match the producer generation before AND after the bounded nofollow read,
        // holding its canonical destination lock through checksum publication.
        engine.invokeMethod("consume", arrayOf(helper, receipt["final"], object : groovy.lang.Closure<Unit>(this) {
            @Suppress("unused")
            fun doCall(observed: Map<*, *>) {
                val digest = (observed["receipt"] as Map<*, *>)["sha256"] as String
                val checksum = acpGateHelperChecksum.get().asFile.toPath()
                if (Files.exists(checksum, LinkOption.NOFOLLOW_LINKS)) {
                    require(Files.isRegularFile(checksum, LinkOption.NOFOLLOW_LINKS)) { "ACP checksum is not regular" }
                }
                Files.newByteChannel(checksum, setOf(StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)).use { channel ->
                    val bytes = ByteBuffer.wrap("$digest  decomp-acp-gate-helper\n".toByteArray(Charsets.UTF_8))
                    while (bytes.hasRemaining()) channel.write(bytes)
                }
            }
        }))
        // Gradle's project/output ownership continues through distribution reads.
        // Independent simultaneous builds require disjoint build outputs; clean or
        // external output replacement during this build is unsupported.

    }
}

val generateExportSupervisorChecksum = tasks.register("generateExportSupervisorChecksum") {
    group = "distribution"
    description = "Writes the content digest shipped with the export supervisor"
    dependsOn(verifyExportSupervisor)
    inputs.file(exportSupervisorBinary)
    outputs.file(exportSupervisorChecksum)

    doLast {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(Files.readAllBytes(exportSupervisorBinary.get().asFile.toPath()))
            .joinToString("") { byte -> "%02x".format(byte) }
        Files.writeString(exportSupervisorChecksum.get().asFile.toPath(), "$digest  decomp-export-supervisor\n")
    }
}

val generateExportSupervisorReference = tasks.register("generateExportSupervisorReference") {
    group = "build"
    description = "Writes the reference the application uses to authenticate its packaged export supervisor"
    dependsOn(verifyExportSupervisor)
    inputs.files(exportSupervisorBinary, exportSupervisorSource)
    outputs.dir(exportSupervisorReferenceDirectory)

    doLast {
        fun sha256(path: Path) = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path))
            .joinToString("") { byte -> "%02x".format(byte) }
        val helper = exportSupervisorBinary.get().asFile.toPath()
        require(System.getProperty("os.arch", "") in setOf("amd64", "x86_64")) {
            "the export supervisor reference is qualified only for Linux x86-64"
        }
        val directory = exportSupervisorReferenceDirectory.get().asFile.toPath()
        Files.createDirectories(directory)
        Files.writeString(directory.resolve("decomp-export-supervisor-v1.properties"), listOf(
            "schemaVersion=1",
            "binaryName=decomp-export-supervisor",
            "architecture=linux-x86-64",
            "helperBytes=${Files.size(helper)}",
            "helperSha256=${sha256(helper)}",
            "sourceSha256=${sha256(exportSupervisorSource.asFile.toPath())}",
        ).joinToString("\n", postfix = "\n"))
    }
}

val generateLlvmBehaviorHelperChecksum = tasks.register("generateLlvmBehaviorHelperChecksum") {
    group = "distribution"
    description = "Writes the digest shipped with the static LLVM behavior helper prerequisite"
    dependsOn(verifyLlvmBehaviorHelper)
    inputs.file(llvmBehaviorHelperBinary)
    outputs.file(llvmBehaviorHelperChecksum)

    doLast {
        val helper = llvmBehaviorHelperBinary.get().asFile.toPath()
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(Files.readAllBytes(helper))
            .joinToString("") { byte -> "%02x".format(byte) }
        require(Files.readString(llvmBehaviorHelperChecksum.get().asFile.toPath()) ==
            "$digest  decomp-llvm-behavior-helper\n") { "Kotlin helper owner emitted a mismatched checksum" }
    }
}

distributions {
    main {
        contents {
            from(frontendDirectory.file("THIRD_PARTY_NOTICES.txt")) {
                into("docs")
                rename { "frontend-THIRD_PARTY_NOTICES.txt" }
            }
            from(acpGateHelperBinary) {
                into("libexec")
                filePermissions { unix("rwxr-xr-x") }
            }
            from(acpGateHelperChecksum) {
                into("libexec")
                filePermissions { unix("rw-r--r--") }
            }
            from(exportSupervisorBinary) {
                into("libexec")
                filePermissions { unix("rwxr-xr-x") }
            }
            from(exportSupervisorChecksum) {
                into("libexec")
                filePermissions { unix("rw-r--r--") }
            }
            from(llvmBehaviorHelperBinary) {
                into("libexec")
                filePermissions { unix("rwxr-xr-x") }
            }
            from(llvmBehaviorHelperChecksum) {
                into("libexec")
                filePermissions { unix("rw-r--r--") }
            }
            from(analysisIoHelperBinary) {
                into("libexec")
                filePermissions { unix("rwxr-xr-x") }
            }
            from(analysisIoHelperChecksum) {
                into("libexec")
                filePermissions { unix("rw-r--r--") }
            }
            from(analysisIoHelperMetadata) {
                into("libexec/analysis-native-io")
                filePermissions { unix("rw-r--r--") }
            }
            from(files(llvmBehaviorHelperSourceCopy, llvmBehaviorHelperBuildRecord, llvmBehaviorHelperReference)) {
                into("libexec")
                filePermissions { unix("rw-r--r--") }
            }
            from(kotlinBootClasspathReference) {
                into("lib")
                filePermissions { unix("rw-r--r--") }
            }
            from(gccBundledGhidraReference) {
                into("lib")
                filePermissions { unix("rw-r--r--") }
            }
            from(llvmHostedWorkerClasspathReference) {
                into("lib")
                filePermissions { unix("rw-r--r--") }
            }
            from(project(":ghidra-bridge").layout.buildDirectory.dir("bundle")) {
                into("libexec/ghidra")
                eachFile {
                    val normalizedMode = if (file.canExecute()) 0x1ed else 0x1a4
                    permissions { unix(normalizedMode) }
                }
            }
            from(oracleNativeLibraryDirectory) {
                into("libexec/oracle-native")
                filePermissions { unix("rw-r--r--") }
            }
        }
    }
}

// Resident checks use process-wide RSS/high-water data. Keep these callback-boundary tests out
// of the shared core-suite worker when CI requests isolated execution, including
// the census test whose authenticated whole-run bound includes earlier RSS peaks.
private val v3BoundaryIsolatedTestMethods = listOf(
    "decompengine.oracle.fulltree.FullTreeFunctionTruthSqliteV3Test.truth v3 final staging recheck rejects rewriting an earlier shard",
    "decompengine.oracle.fulltree.FullTreeFunctionTruthSqliteV3Test.truth v3 publication retains member guards through rename and revokes raced output",
    "decompengine.oracle.fulltree.FullTreeFunctionTruthSqliteV3Test.truth v3 rederives observation census and preserves one score row per RVA",
)
private val isolateV3BoundaryTests = providers.gradleProperty("isolateV3BoundaryTests")
    .map { it == "true" }
    .orElse(false)
private val gccCompilerEnginePlanningTestClass = "decompengine.oracle.gcc.GccCompilerEnginePlanningTest"

/** Requires a bounded little-endian ELF64 executable for the build host with no interpreter or DT_NEEDED. */
fun requireStaticElfExecutable(helper: Path, label: String) {
    val size = Files.size(helper)
    require(size in 64L..(4L * 1024 * 1024)) { "$label must be a bounded ELF64 executable" }
    val bytes = Files.readAllBytes(helper)
    require(bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() && bytes[2] == 'L'.code.toByte() &&
        bytes[3] == 'F'.code.toByte() && bytes[4] == 2.toByte() && bytes[5] == 1.toByte()) {
        "$label must be a little-endian ELF64 executable"
    }
    val elf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    val expectedMachine = when (System.getProperty("os.arch", "")) {
        "amd64", "x86_64" -> 62
        "aarch64" -> 183
        else -> error("unsupported $label architecture")
    }
    require(elf.getShort(18).toInt() and 0xffff == expectedMachine) { "$label architecture does not match the build host" }
    val programOffset = elf.getLong(32)
    val programEntrySize = elf.getShort(54).toInt() and 0xffff
    val programCount = elf.getShort(56).toInt() and 0xffff
    require(programOffset >= 0 && programEntrySize >= 56 && programCount > 0) { "$label has an invalid ELF program-header table" }
    repeat(programCount) { index ->
        val offset = Math.addExact(programOffset, Math.multiplyExact(index.toLong(), programEntrySize.toLong()))
        require(offset <= bytes.size.toLong() - programEntrySize) { "$label program headers exceed the artifact" }
        when (elf.getInt(offset.toInt())) {
            3 -> error("$label must not contain PT_INTERP")
            2 -> {
                val dynamicOffset = elf.getLong(offset.toInt() + 8)
                val dynamicSize = elf.getLong(offset.toInt() + 32)
                require(dynamicOffset >= 0 && dynamicSize >= 0 && dynamicSize % 16L == 0L &&
                    dynamicOffset <= bytes.size.toLong() - dynamicSize) { "$label dynamic table is malformed" }
                var cursor = dynamicOffset
                var terminated = false
                while (cursor < dynamicOffset + dynamicSize) {
                    when (elf.getLong(cursor.toInt())) {
                        0L -> { terminated = true; break }
                        1L -> error("$label must not contain DT_NEEDED")
                    }
                    cursor += 16L
                }
                require(terminated) { "$label dynamic table is unterminated" }
            }
        }
    }
}

private fun configureOracleTestRuntime(testTask: Test) {
    if (providers.environmentVariable("DECOMP_REQUIRE_GCC_ENGINE_CLI").orNull == "true") {
        // The test JVM retains large captured records; this is not aggregate RSS qualification.
        testTask.maxHeapSize = "8g"
        testTask.outputs.upToDateWhen { false }
        testTask.outputs.cacheIf("live GCC CLI qualification must execute") { false }
    }
    if (providers.environmentVariable("DECOMP_REQUIRE_GCC_DWARF_INTERFACES").orNull == "true") {
        // Repeated bounded captures retain both bundles; modeled record limits are not JVM RSS.
        testTask.maxHeapSize = "8g"
        testTask.outputs.upToDateWhen { false }
        testTask.outputs.cacheIf("retained GCC DWARF qualification must execute") { false }
    }
    // Keep the split test tasks on the same staged native/runtime inputs as the regular suite.
    testTask.dependsOn("installDist")
    testTask.dependsOn(stageOracleNativeLibraries)
    testTask.dependsOn(":ghidra-bridge:stageBundle")
    val testInstalledGhidra = providers.environmentVariable("RUN_REAL_GHIDRA").orNull == "true" ||
        providers.environmentVariable("RUN_REAL_GHIDRA_CALL_SITES").orNull == "true" ||
        providers.environmentVariable("RUN_REAL_GHIDRA_NATIVE_CALLS").orNull == "true"
    if (providers.environmentVariable("RUN_REAL_GHIDRA_PURE_RENDERING").orNull == "true") {
        require(providers.environmentVariable("RUN_REAL_GHIDRA").orNull == "true") {
            "native rendering parity requires installed bundled Ghidra execution"
        }
        testTask.outputs.upToDateWhen { false }
        testTask.outputs.cacheIf("native rendering parity must execute") { false }
    }
    if (testInstalledGhidra) testTask.dependsOn("installDist")
    testTask.dependsOn(generateAcpGateHelperChecksum)
    testTask.dependsOn(generateExportSupervisorChecksum)
    testTask.inputs.files(exportSupervisorBinary, exportSupervisorChecksum)
    testTask.dependsOn(generateLlvmBehaviorHelperChecksum)
    testTask.dependsOn(buildAnalysisIoHelper)
    testTask.inputs.files(analysisIoHelperBinary, analysisIoHelperChecksum)
    testTask.inputs.dir(analysisIoHelperMetadata)
    testTask.dependsOn(generateKotlinBootClasspathReference)
    testTask.dependsOn(generateGccBundledGhidraReference)
    testTask.dependsOn(generateLlvmHostedWorkerClasspathReference)
    testTask.inputs.file(acpGateHelperBinary)
    testTask.inputs.file(acpGateHelperChecksum)
    testTask.inputs.file(llvmBehaviorHelperBinary)
    testTask.inputs.file(llvmBehaviorHelperChecksum)
    testTask.inputs.files(llvmBehaviorHelperSourceCopy, llvmBehaviorHelperBuildRecord, llvmBehaviorHelperReference)
    testTask.inputs.file(kotlinBootClasspathReference)
    testTask.inputs.file(gccBundledGhidraReference)
    testTask.inputs.file(llvmHostedWorkerClasspathReference)
    testTask.inputs.dir(kotlinBootRuntimeDirectory)
    testTask.doFirst {
        testTask.systemProperty("decompengine.analysis.io.testHelper", analysisIoHelperBinary.get().asFile.absolutePath)
        testTask.systemProperty("decompengine.analysis.io.helper", analysisIoHelperBinary.get().asFile.absolutePath)
        testTask.systemProperty("decompengine.analysis.io.testCompiler", file(analysisIoHelperCompiler.get()).canonicalPath)
        testTask.systemProperty("decompengine.oracle.nativeLibraryDirectory", oracleNativeLibraryDirectory.get().asFile.absolutePath)
        val ghidraBundle = if (testInstalledGhidra) layout.buildDirectory.dir("install/llm_bin_patch/libexec/ghidra")
            else project(":ghidra-bridge").layout.buildDirectory.dir("bundle")
        testTask.systemProperty("decompengine.ghidra.bundle", ghidraBundle.get().asFile.absolutePath)
        val ghidraReference = if (testInstalledGhidra) {
            layout.buildDirectory.file("install/llm_bin_patch/lib/gcc-bundled-ghidra-reference-v1.json")
        } else gccBundledGhidraReference
        testTask.systemProperty("decompengine.oracle.gcc.bundledGhidraReference", ghidraReference.get().asFile.absolutePath)
        testTask.systemProperty("decompengine.oracle.gcc.bundledGhidraRoot", ghidraBundle.get().asFile.absolutePath)
        testTask.systemProperty("decompengine.ghidra.provenanceArchive", File(gradle.gradleUserHomeDir,
            "caches/decomp-ghidra/ghidra_12.1.3_PUBLIC_20260817.zip").absolutePath)
        testTask.systemProperty(
            "decompengine.acp.gateHelperExecutable",
            acpGateHelperBinary.get().asFile.absolutePath,
        )
        testTask.systemProperty(
            "decompengine.acp.gateHelperChecksum",
            acpGateHelperChecksum.get().asFile.absolutePath,
        )
        testTask.systemProperty("decompengine.export.supervisorExecutable", exportSupervisorBinary.get().asFile.absolutePath)
        testTask.systemProperty(
            "decompengine.oracle.behavior.nativeHelperExecutable",
            llvmBehaviorHelperBinary.get().asFile.absolutePath,
        )
        testTask.systemProperty(
            "decompengine.oracle.behavior.nativeHelperChecksum",
            llvmBehaviorHelperChecksum.get().asFile.absolutePath,
        )
        testTask.systemProperty("decompengine.oracle.behavior.nativeHelperBuildDirectory", llvmBehaviorHelperDirectory.get().asFile.absolutePath)
        testTask.systemProperty("decompengine.oracle.behavior.nativeHelperInstalledRoot", layout.buildDirectory.dir("install/llm_bin_patch").get().asFile.absolutePath)
        testTask.systemProperty("decompengine.oracle.behavior.nativeHelperCompiler", file(llvmBehaviorHelperCompiler.get()).canonicalPath)
        testTask.systemProperty(
            "decompengine.oracle.gcc.bootKeeperClasspathReference",
            kotlinBootClasspathReference.get().asFile.absolutePath,
        )
        testTask.systemProperty(
            "decompengine.oracle.gcc.bootKeeperClasspathRoot",
            kotlinBootRuntimeDirectory.get().asFile.absolutePath,
        )
        testTask.systemProperty(
            "decompengine.oracle.behavior.hostedWorkerClasspathReference",
            llvmHostedWorkerClasspathReference.get().asFile.absolutePath,
        )
        testTask.systemProperty(
            "decompengine.oracle.behavior.hostedWorkerClasspathRoot",
            kotlinBootRuntimeDirectory.get().asFile.absolutePath,
        )
    }
    testTask.environment(
        "DECOMP_ACP_PARENT_SECRET_CANARY",
        "decomp-acp-parent-secret-canary-must-not-cross-the-sandbox",
    )
}

// This task is a required real-tool lane when selected, with no optional no-op or cached credit.
tasks.register<Test>("realAngrQualification") {
    group = "verification"
    description = "Requires real Angr discovery on the authored argv/stdin fixture"
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    useJUnitPlatform()
    filter {
        includeTestsMatching("decompengine.exploration.AutomaticExplorationTest.real angr symbolically discovers branching argv and stdin when configured")
        isFailOnNoMatchingTests = true
    }
    val python = providers.environmentVariable("ANGR_PYTHON").orElse("")
    val evidenceRoot = layout.buildDirectory.dir("angr-qualification").get().asFile
    val temporaryRoot = evidenceRoot.resolve("tmp")
    environment = mapOf(
        "ANGR_PYTHON" to python.get(),
        "PATH" to "/usr/bin:/bin",
        "LANG" to "C.UTF-8",
        "LC_ALL" to "C.UTF-8",
        "TMPDIR" to temporaryRoot.absolutePath,
        "PYTHONDONTWRITEBYTECODE" to "1",
        "PYTHONNOUSERSITE" to "1",
    )
    systemProperty("java.io.tmpdir", temporaryRoot.absolutePath)
    systemProperty("decompengine.angr.evidenceRoot", evidenceRoot.absolutePath)
    maxHeapSize = "512m"
    maxParallelForks = 1
    timeout.set(Duration.ofMinutes(3))
    outputs.upToDateWhen { false }
    outputs.cacheIf("Real Angr qualification requires fresh discovery") { false }
    doFirst {
        require(python.get().isNotBlank() && File(python.get()).isAbsolute && File(python.get()).canExecute()) {
            "realAngrQualification requires an executable absolute ANGR_PYTHON"
        }
        Files.createDirectories(temporaryRoot.toPath())
    }
}

// JUnit can silently omit expression-bodied Kotlin tests with non-void JVM returns.
// Inspect compiled metadata before every root Test route; do not alter selection or worker bounds.
val junitSignatureEvidence = layout.buildDirectory.dir("reports/junit-signatures")
val junitSignatureCompiler = javaToolchains.compilerFor {
    languageVersion.set(JavaLanguageVersion.of(21))
}
val verifyJunitSignatureGuard = tasks.register<Exec>("verifyJunitSignatureGuard") {
    group = "verification"
    description = "Exercises compiled JUnit signature validation with real authored javac fixtures"
    inputs.files("scripts/check-junit-signatures.py", "scripts/test-junit-signatures.py")
    outputs.file(junitSignatureEvidence.map { it.file("controls.json") })
    outputs.upToDateWhen { false }
    timeout.set(Duration.ofMinutes(2))
    doFirst {
        commandLine("python3", "-B", "scripts/test-junit-signatures.py",
            "--javac", junitSignatureCompiler.get().executablePath.asFile.absolutePath,
            "--work-root", layout.buildDirectory.dir("junit-signature-controls").get().asFile.absolutePath,
            "--report", junitSignatureEvidence.get().file("controls.json").asFile.absolutePath)
    }
}
val verifyCompiledJunitSignatures = tasks.register<Exec>("verifyCompiledJunitSignatures") {
    group = "verification"
    description = "Rejects non-void ordinary JUnit methods before discovery can silently omit them"
    dependsOn(tasks.named("testClasses"), verifyJunitSignatureGuard)
    inputs.file("scripts/check-junit-signatures.py")
    inputs.files(sourceSets["test"].output.classesDirs)
    outputs.file(junitSignatureEvidence.map { it.file("compiled-signatures.json") })
    outputs.upToDateWhen { false }
    timeout.set(Duration.ofMinutes(2))
    doFirst {
        // Java's NO-SOURCE output directory need not exist; at least one compiled root is mandatory.
        val roots = sourceSets["test"].output.classesDirs.files.filter { it.exists() }.sortedBy { it.absolutePath }
        require(roots.isNotEmpty()) { "No root-project compiled test classes exist for JUnit signature verification" }
        commandLine(listOf("python3", "-B", "scripts/check-junit-signatures.py",
            "--report", junitSignatureEvidence.get().file("compiled-signatures.json").asFile.absolutePath) +
            roots.flatMap { listOf("--class-root", it.absolutePath) })
    }
}
// Each Test task execution gets a fresh, owner-only temporary root build/t/<base36 counter>, created
// with an exclusive mkdir so an existing root (or a link planted at that name) is skipped, never reused.
// Nothing here deletes or traverses test temporary roots: JUnit already deletes @TempDir contents after
// each test, and the per-execution roots left behind accumulate only under the gitignored build/ until
// `./gradlew clean` removes them. A counter rather than a random name keeps the root to one or two
// characters, because Unix socket fixtures under it must fit Linux's 108-byte sun_path even in nested
// worktrees (RepositoryTemporaryRootTest binds the longest fixture socket path).
// Assumes build/ and build/t are not attacker-planted links: createDirectories follows them, the same trust
// boundary as every other Gradle output under build/.
fun createTestTemporaryRoot(parent: Path): Path {
    Files.createDirectories(parent)
    val ownerOnly = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    for (index in 0 until 36 * 36) {
        try {
            return Files.createDirectory(parent.resolve(index.toString(36)), ownerOnly)
        } catch (_: FileAlreadyExistsException) {
            // Taken by an earlier or concurrent execution; try the next name.
        }
    }
    error("no unused test temporary root under $parent; run ./gradlew clean")
}
tasks.withType<Test>().configureEach {
    dependsOn(verifyCompiledJunitSignatures)
    // HotSpot otherwise writes /tmp/hsperfdata_<user>/<pid> for every worker regardless of java.io.tmpdir.
    jvmArgs("-XX:-UsePerfData")
    // Keep @TempDir, Files.createTempDirectory and native temp files inside the repository.
    // Specialized tasks that already choose java.io.tmpdir keep their own roots; whichever
    // doFirst runs first, the explicit override wins. Set at execution time so the absolute
    // path never becomes a cache-key input.
    val repositoryTemporaryParent = layout.buildDirectory.dir("t")
    val testRepositoryRoot = layout.projectDirectory.asFile.absolutePath
    doFirst {
        val testTask = this as Test
        testTask.systemProperty("decompengine.test.repositoryRoot", testRepositoryRoot)
        if (!testTask.systemProperties.containsKey("java.io.tmpdir")) {
            val root = createTestTemporaryRoot(repositoryTemporaryParent.get().asFile.toPath()).toFile()
            testTask.systemProperty("java.io.tmpdir", root.absolutePath)
            testTask.systemProperty("jna.tmpdir", root.absolutePath)
            testTask.environment("TMPDIR", root.absolutePath)
        }
    }
}

// A single build invocation must finish installation and test compilation before sealing.
// Starting another build after sealing regenerates native-helper provenance and changes the JAR.
// CI cleans and records the source pin before invoking this opt-in route; the seal rejects stale output.
if (providers.gradleProperty("qualifyGhidraInvocation").orNull == "true") {
    require(providers.environmentVariable("RUN_REAL_GHIDRA").orNull == "true") {
        "Ghidra invocation qualification requires the real bundled worker lane"
    }
    require(!gradle.startParameter.isBuildCacheEnabled &&
        providers.gradleProperty("kotlin.incremental").orNull == "false") {
        "Ghidra invocation qualification requires cache-disabled, nonincremental compilation"
    }
    val sealInvocationBuild = tasks.register<Exec>("sealGhidraInvocationBuild") {
        group = "verification"
        description = "Seals fresh compiled and installed bytes before the hosted invocation probe"
        dependsOn("installDist", "testClasses")
        inputs.file("src/test/python/ghidra_invocation_provenance.py")
        inputs.file(layout.buildDirectory.file("orchestration/ghidra-invocation-source-pin.json"))
        outputs.file(layout.buildDirectory.file("orchestration/ghidra-invocation-build-provenance.json"))
        outputs.upToDateWhen { false }
        timeout.set(Duration.ofMinutes(1))
        commandLine("python3", "-B", "src/test/python/ghidra_invocation_provenance.py", "seal")
    }
    tasks.named<Test>("test") {
        dependsOn(sealInvocationBuild)
        outputs.upToDateWhen { false }
    }
}

val c4aTestFixtures = layout.buildDirectory.dir("c4a-test-fixtures")
val c4aTestKeytool = javaToolchains.launcherFor {
    languageVersion.set(JavaLanguageVersion.of(21))
}
val generateC4aTestFixtures = tasks.register<Exec>("generateC4aTestFixtures") {
    group = "verification"
    description = "Generates fresh bounded synthetic certificates for C4a loopback TLS tests"
    inputs.file("scripts/generate-chatgpt-transport-c4a-fixtures.py")
    outputs.dir(c4aTestFixtures)
    outputs.upToDateWhen { false }
    timeout.set(Duration.ofMinutes(2))
    onlyIf { providers.gradleProperty("ciTestShard").orNull in listOf(null, "core", "core-main") }
    doFirst {
        commandLine(
            "python3", "-B", "scripts/generate-chatgpt-transport-c4a-fixtures.py",
            "--keytool", c4aTestKeytool.get().metadata.installationPath.file("bin/keytool").asFile.absolutePath,
            "--output", c4aTestFixtures.get().asFile.absolutePath,
        )
    }
}
val c4aShutdownIsolated = tasks.register<Test>("c4aShutdownIsolated") {
    group = "verification"
    description = "Runs the process-global C4a shutdown test in its own bounded JVM"
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    useJUnitPlatform { includeTags("shutdown") }
    filter {
        includeTestsMatching("decompengine.builtin.provider.ChatGptPlanTransportLifetimeV1Test")
        isFailOnNoMatchingTests = true
    }
    forkEvery = 1
    maxParallelForks = 1
    maxHeapSize = "512m"
    timeout.set(Duration.ofMinutes(2))
    outputs.upToDateWhen { false }
    outputs.cacheIf("C4a shutdown must run in a fresh test JVM") { false }
    onlyIf { providers.gradleProperty("ciTestShard").orNull in listOf(null, "core", "core-main") }
    jvmArgs("-XX:-UsePerfData")
    doFirst {
        check(temporaryDir.isDirectory || temporaryDir.mkdirs()) { "C4a shutdown temporary directory unavailable" }
        systemProperty("java.io.tmpdir", temporaryDir.absolutePath)
        environment("TMPDIR", temporaryDir.absolutePath)
    }
}

tasks.test {
    // The authenticated model boundary returns a real 512 MiB array in the largest ordinary test.
    maxHeapSize = "2g"
    val shard = providers.gradleProperty("ciTestShard").orNull
    when (shard) {
        null -> useJUnitPlatform { excludeTags("shutdown") }
        "core", "core-main", "core-oracle" -> useJUnitPlatform { excludeTags("ci-live", "shutdown") }
        "live" -> useJUnitPlatform { includeTags("ci-live"); excludeTags("shutdown") }
        else -> error("unsupported ciTestShard: $shard")
    }
    dependsOn(generateC4aTestFixtures, c4aShutdownIsolated)
    doFirst {
        systemProperty("c4.fixtures", c4aTestFixtures.get().asFile.absolutePath)
    }
    val livePackagePartition = providers.gradleProperty("ciLivePackagePartition").orNull
    if (livePackagePartition != null) {
        require(shard == "live") { "ciLivePackagePartition requires ciTestShard=live" }
        filter {
            when (livePackagePartition) {
                "fulltree" -> includeTestsMatching("decompengine.oracle.fulltree.*")
                "rest" -> {
                    includeTestsMatching("*")
                    excludeTestsMatching("decompengine.oracle.fulltree.*")
                }
                else -> error("unsupported ciLivePackagePartition: $livePackagePartition")
            }
            isFailOnNoMatchingTests = true
        }
    }
    // A package and its complement partition future classes without a hand-maintained inventory.
    when (shard) {
        "core-main" -> filter {
            includeTestsMatching("*")
            excludeTestsMatching("decompengine.oracle.*")
            isFailOnNoMatchingTests = true
        }
        "core-oracle" -> filter {
            includeTestsMatching("decompengine.oracle.*")
            isFailOnNoMatchingTests = true
        }
        else -> Unit
    }
    if (isolateV3BoundaryTests.get() && shard != "live") {
        filter { v3BoundaryIsolatedTestMethods.forEach { excludeTestsMatching(it) } }
    }
    if (shard != "live") {
        // Its production RSS monitor observes process-wide history, including earlier tests.
        filter { excludeTestsMatching(gccCompilerEnginePlanningTestClass) }
    }
    if (shard == null || shard == "core" || shard == "core-oracle") {
        // These existing required gates have one owner in partitioned CI; full/core retain them.
        dependsOn(snapshotCapsuleAuditDataTest)
        dependsOn("gccCompilerEnginePlanningIsolated")
    }
    configureOracleTestRuntime(this)
}

tasks.register<Test>("gccSignedSourceQualification") {
    group = "verification"
    description = "Requires the exact signed GCC release and source-only boundary controls"
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    useJUnitPlatform()
    filter {
        listOf("GccSourceOpenPgpTest", "GccSourceArchiveTest", "GccSignedSourceTest", "GccSignedSourceQualificationTest")
            .forEach { includeTestsMatching("decompengine.oracle.gcc.$it") }
        isFailOnNoMatchingTests = true
    }
    dependsOn(stageOracleNativeLibraries)
    doFirst {
        systemProperty("decompengine.oracle.nativeLibraryDirectory", oracleNativeLibraryDirectory.get().asFile.absolutePath)
        check(temporaryDir.isDirectory || temporaryDir.mkdirs())
        systemProperty("java.io.tmpdir", temporaryDir.absolutePath)
        systemProperty("jna.tmpdir", temporaryDir.absolutePath)
        environment("TMPDIR", temporaryDir.absolutePath)
    }
    environment("DECOMP_REQUIRE_GCC_SIGNED_SOURCE", "1")
    maxParallelForks = 1
    maxHeapSize = "512m"
    timeout.set(Duration.ofMinutes(15))
    outputs.upToDateWhen { false }
    outputs.cacheIf("signed GCC source qualification must execute") { false }
}

// Select the entire class, including future methods, in a worker with no earlier suite RSS peak.
// A dependency of test keeps this required for local check and the full/core CI entry points.
tasks.register<Test>("gccCompilerEnginePlanningIsolated") {
    group = "verification"
    description = "Runs GCC planning RSS-sensitive tests in a fresh bounded test JVM"
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    useJUnitPlatform { excludeTags("ci-live") }
    filter {
        includeTestsMatching(gccCompilerEnginePlanningTestClass)
        isFailOnNoMatchingTests = true
    }
    forkEvery = 1
    maxParallelForks = 1
    outputs.upToDateWhen { false }
    outputs.cacheIf("GCC planning tests must measure a fresh test JVM") { false }
    onlyIf { providers.gradleProperty("ciTestShard").orNull in listOf(null, "core", "core-oracle") }
    configureOracleTestRuntime(this)
    // Leave headroom below the unchanged 2 GiB production/fixture RSS cap, even with live env flags.
    maxHeapSize = "512m"
}

private fun registerV3BoundaryIsolatedTest(taskName: String, testMethod: String) =
    tasks.register<Test>(taskName) {
        group = "verification"
        description = "Runs one V3 resident-memory-sensitive test in a fresh test JVM"
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath
        useJUnitPlatform { excludeTags("ci-live") }
        filter { includeTestsMatching(testMethod) }
        forkEvery = 1
        maxParallelForks = 1
        outputs.upToDateWhen { false }
        outputs.cacheIf("V3 boundary tests must measure a fresh test JVM") { false }
        onlyIf {
            isolateV3BoundaryTests.get() &&
                providers.gradleProperty("ciTestShard").orNull in listOf(null, "core", "core-oracle")
        }
        configureOracleTestRuntime(this)
    }

private val v3BoundaryFinalStagingIsolated = registerV3BoundaryIsolatedTest(
    "v3BoundaryFinalStagingIsolated", v3BoundaryIsolatedTestMethods[0],
)
private val v3BoundaryPublicationIsolated = registerV3BoundaryIsolatedTest(
    "v3BoundaryPublicationIsolated", v3BoundaryIsolatedTestMethods[1],
)
private val v3BoundaryCensusIsolated = registerV3BoundaryIsolatedTest(
    "v3BoundaryCensusIsolated", v3BoundaryIsolatedTestMethods[2],
)
v3BoundaryFinalStagingIsolated.configure { shouldRunAfter(tasks.named("test")) }
v3BoundaryPublicationIsolated.configure { shouldRunAfter(v3BoundaryFinalStagingIsolated) }
v3BoundaryCensusIsolated.configure { shouldRunAfter(v3BoundaryPublicationIsolated) }

dependencies {
    implementation("com.agentclientprotocol:acp:0.30.1")
    implementation("com.fasterxml.jackson.core:jackson-core:2.21.5")
    implementation("io.github.optimumcode:json-schema-validator:0.5.5")
    implementation("net.java.dev.jna:jna:5.19.1")
    implementation("org.bouncycastle:bcpg-jdk18on:1.85")
    implementation("org.bouncycastle:bcutil-jdk18on:1.85")
    implementation("org.bouncycastle:bcprov-jdk18on") {
        version { strictly("1.85.2") }
    }
    implementation("org.xerial:sqlite-jdbc:3.53.2.1")
    implementation("org.tukaani:xz:1.12")
    runtimeOnly("org.slf4j:slf4j-nop:2.0.16")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testImplementation(kotlin("test"))
    implementation("org.apache.commons:commons-compress:1.28.0")
    implementation("io.airlift:aircompressor:2.0.3")
}

tasks.processResources {
    dependsOn(generateExportSupervisorReference)
    from(exportSupervisorReferenceDirectory) {
        into("export-supervisor")
        duplicatesStrategy = DuplicatesStrategy.FAIL
    }
    dependsOn(buildAnalysisIoHelper)
    from(analysisIoHelperMetadata) {
        into("analysis-native-io")
        duplicatesStrategy = DuplicatesStrategy.FAIL
    }
    doFirst {
        val previous = destinationDir.resolve("analysis-native-io")
        if (previous.exists()) require(previous.deleteRecursively()) { "Cannot clear stale analysis I/O generated resources" }
    }
    dependsOn(buildLlvmBehaviorHelper)
    from(llvmBehaviorHelperDirectory) {
        include("decomp_llvm_behavior_helper.c", "decomp-llvm-behavior-helper-build-v2.json",
            "llvm-behavior-native-helper-deployment-reference-v1.json")
        into("oracle/native-helper")
    }
    doFirst {
        val previous = destinationDir.resolve("oracle/native-helper")
        check(!previous.exists() || previous.deleteRecursively()) { "Could not remove stale generated native helper resources" }
    }
    from("oracle") {
        include("**/*.schema.json", "kotlin-schema-inventory-v1.json", "llvm/22.1.6/native-runtime-measurement-v2.Dockerfile")
        into("oracle")
    }
}

listOf("installDist", "distZip", "distTar").forEach { taskName ->
    tasks.named(taskName) { dependsOn(buildAnalysisIoHelper) }
    tasks.named(taskName) { dependsOn(generateExportSupervisorChecksum) }
    tasks.named(taskName) {
        dependsOn(":ghidra-bridge:stageBundle")
        dependsOn(stageOracleNativeLibraries)
        inputs.property("ghidraBundlePermissionsVersion", 2)
        dependsOn(generateAcpGateHelperChecksum)
        dependsOn(generateLlvmBehaviorHelperChecksum)
        dependsOn(generateKotlinBootClasspathReference)
        dependsOn(generateGccBundledGhidraReference)
        dependsOn(generateLlvmHostedWorkerClasspathReference)
    }
}

tasks.named<JavaExec>("run") {
    dependsOn(":ghidra-bridge:stageBundle")
    systemProperty("decompengine.ghidra.bundle", project(":ghidra-bridge").layout.buildDirectory.dir("bundle").get().asFile.absolutePath)
}

/** Cooperating writers only: ancestors must be trusted; arbitrary same-owner interference is excluded. */
object AtomicInstallPublisher {
    data class Replacement(val logicalName: String, val source: Path, val target: Path,
        val mode: Set<java.nio.file.attribute.PosixFilePermission>, val expectedLength: Long, val expectedSha256: String)
    fun digest(path: Path): String {
        val hash = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
            val bytes = ByteArray(65536)
            while (true) { val count = input.read(bytes); if (count < 0) break; hash.update(bytes, 0, count) }
        }
        return HexFormat.of().formatHex(hash.digest())
    }
    fun mode(path: Path) = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
    private fun trusted(path: Path, owned: Boolean) {
        require(!Files.isSymbolicLink(path)) { "Symbolic link in install trust boundary: $path" }
        val ownerUid = (Files.getAttribute(path, "unix:uid", LinkOption.NOFOLLOW_LINKS) as Number).toLong()
        val currentUid = UnixSystem().uid
        require(ownerUid == currentUid || (!owned && ownerUid == 0L)) { "Untrusted install owner: $path (uid=$ownerUid)" }
        require(Files.getFileStore(path).supportsFileAttributeView("posix")) { "Atomic installation requires a POSIX trust boundary: $path" }
        val permissions = mode(path)
        require(PosixFilePermission.GROUP_WRITE !in permissions &&
            PosixFilePermission.OTHERS_WRITE !in permissions) { "Foreign-writable install path: $path" }
    }
    fun directory(path: Path, owned: Boolean = true) {
        require(path.isAbsolute && path.normalize() == path) { "Noncanonical install directory: $path" }
        path.parent?.let { directory(it, false) }
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) Files.createDirectory(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-xr-x")))
        require(Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) && path.toRealPath() == path) { "Invalid install directory: $path" }
        trusted(path, owned)
    }
    fun prepare(root: Path): Path {
        directory(root)
        val key = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(root.toString().toByteArray(Charsets.UTF_8)))
        return root.resolveSibling(".install-$key.lock")
    }
    class Writer : AutoCloseable {
        private var channel: FileChannel? = null
        private var lock: FileLock? = null
        @Synchronized fun acquire(root: Path) {
            check(channel == null) { "Install writer already acquired" }
            val path = prepare(root)
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                try { Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))) }
                catch (_: java.nio.file.FileAlreadyExistsException) { /* another cooperating writer */ }
            }
            require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) { "Invalid install lock: $path" }
            trusted(path, true)
            require((Files.getAttribute(path, "unix:nlink", LinkOption.NOFOLLOW_LINKS) as Number).toInt() == 1) { "Hard-linked install lock: $path" }
            val opened = FileChannel.open(path, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
            try {
                val held = try { opened.tryLock() } catch (_: java.nio.channels.OverlappingFileLockException) { null }
                check(held != null) { "Another installDist writer holds $path" }
                channel = opened; lock = held
                directory(root.resolve("lib")); directory(root.resolve("bin"))
            } catch (failure: Throwable) { opened.close(); channel = null; lock = null; throw failure }
        }
        @Synchronized override fun close() { try { lock?.release() } finally { lock = null; channel?.close(); channel = null } }
    }
    // Test-only seams wrap actual production operations; no CLI bypass or non-atomic fallback.
    open class IO {
        open fun event(phase: String, path: Path) {}
        open fun copy(source: Path, target: Path) { Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING) }
        open fun forceFile(path: Path) { FileChannel.open(path, StandardOpenOption.WRITE).use { it.force(true) } }
        open fun move(source: Path, target: Path) { Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING) }
        open fun forceDirectory(path: Path) { FileChannel.open(path, StandardOpenOption.READ).use { it.force(true) } }
        open fun prune(path: Path) { Files.delete(path) }
    }
    private fun regular(path: Path) = Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)
    private fun matches(path: Path, r: Replacement) = regular(path) && Files.size(path) == r.expectedLength && digest(path) == r.expectedSha256 && mode(path) == r.mode
    fun publish(root: Path, replacements: List<Replacement>, appName: String, io: IO = IO()) {
        val lib = root.resolve("lib"); val bin = root.resolve("bin")
        directory(lib); directory(bin)
        require(replacements.map { it.target }.toSet().size == replacements.size) { "Duplicate protected destination" }
        require(replacements.sumOf { it.expectedLength } <= 4L * 1024 * 1024 * 1024) { "Protected byte limit exceeded" }
        val staged = mutableListOf<Pair<Replacement, Path>>()
        var phase = "preflight"
        var renames = 0
        var prunes = 0
        var renameAttempts = 0
        var pruneAttempts = 0
        var primary: Throwable? = null
        try {
            for (r in replacements) {
                require(r.target.parent == lib || r.target.parent == bin) { "Protected target escaped installation: ${r.target}" }
                require(r.target.normalize() == r.target && r.logicalName == r.target.fileName.toString())
                require(!Files.exists(r.target, LinkOption.NOFOLLOW_LINKS) || regular(r.target)) { "Invalid protected target: ${r.target}" }
                require(regular(r.source) && r.expectedLength in 1..(512L * 1024 * 1024)) { "Invalid protected source: ${r.source}" }
                require(Files.size(r.source) == r.expectedLength && digest(r.source) == r.expectedSha256) { "Source changed before copy: ${r.source}" }
            }
            for (r in replacements) {
                phase = "stage ${r.target}"
                val temp = Files.createTempFile(r.target.parent, ".install-", ".tmp")
                staged += r to temp // register ownership immediately, including failed copies/forces
                io.event("source-before-copy", r.source)
                require(Files.size(r.source) == r.expectedLength && digest(r.source) == r.expectedSha256) { "Source changed before copy: ${r.source}" }
                io.copy(r.source, temp)
                Files.setPosixFilePermissions(temp, r.mode)
                io.event("source-after-copy", r.source)
                require(Files.size(r.source) == r.expectedLength && digest(r.source) == r.expectedSha256 && matches(temp, r)) { "Source/stage changed during copy: ${r.source}" }
                io.forceFile(temp)
                io.event("staged", r.target)
            }
            fun commit(pair: Pair<Replacement, Path>) {
                val (r, temp) = pair
                phase = "rename ${r.target}"
                if (!matches(r.target, r)) {
                    io.event("before-rename", r.target)
                    renameAttempts++
                    io.move(temp, r.target); renames++
                }
                phase = "directory-force ${r.target}"
                io.forceDirectory(r.target.parent)
                require(matches(r.target, r)) { "Published validation failed: ${r.target}" }
                io.event("published", r.target)
            }
            staged.filter { it.first.target.parent == lib }.sortedWith(compareBy<Pair<Replacement, Path>> {
                if (it.first.logicalName == appName) 1 else if (it.first.logicalName.endsWith(".jar")) 0 else 2
            }.thenBy { it.first.logicalName }).forEach { commit(it) }
            phase = "prune stale protected JARs"
            val expected = replacements.filter { it.target.parent == lib }.map { it.logicalName }.toSet()
            Files.list(lib).use { entries -> entries.filter { it.fileName.toString().endsWith(".jar") && it.fileName.toString() !in expected }.sorted().forEach {
                require(regular(it)) { "Invalid stale JAR: $it" }; pruneAttempts++; io.prune(it); prunes++
            } }
            phase = "prune directory-force"
            io.forceDirectory(lib)
            phase = "validate protected lib closure"
            val actual = Files.list(lib).use { entries -> entries.filter { it.fileName.toString().endsWith(".jar") || it.fileName.toString() in expected }.map { it.fileName.toString() }.toList().toSet() }
            require(actual == expected) { "Protected installed lib set mismatch: $actual != $expected" }
            replacements.filter { it.target.parent == lib }.forEach { require(matches(it.target, it)) { "Lib verification failed: ${it.target}" } }
            io.event("lib-validated", lib)
            staged.filter { it.first.target.parent == bin }.sortedBy { it.first.logicalName }.forEach { commit(it) }
            phase = "final verification"
            replacements.forEach { require(matches(it.target, it)) { "Final protected verification failed: ${it.target}" } }
        } catch (failure: Throwable) {
            val wrapped = IllegalStateException("installDist atomic publication failed during $phase; completed renames=$renames, prunes=$prunes, rename attempts=$renameAttempts, prune attempts=$pruneAttempts; " +
                if (renameAttempts == 0 && pruneAttempts == 0) "protected targets unchanged (unprotected Sync files may have changed)" else "mixed complete generation possible; durability may be unconfirmed; retry under exclusive ownership", failure)
            primary = wrapped; throw wrapped
        } finally {
            var cleanup: Throwable? = null
            staged.forEach { (_, temp) -> try { Files.deleteIfExists(temp) } catch (failure: Throwable) {
                if (cleanup == null) cleanup = failure else cleanup!!.addSuppressed(failure)
            } }
            cleanup?.let { if (primary != null) primary!!.addSuppressed(it) else throw IllegalStateException("Protected publication completed but own-temp cleanup failed", it) }
        }
    }
}

// Explicit qualification only. No analysis/runtime behavior or ordinary task outcome changes.
val ghidraOverlapEvidence = providers.gradleProperty("ghidraInstallOverlapEvidence").map { value ->
    val directory = file(value).toPath().toAbsolutePath().normalize()
    require(directory.startsWith(layout.buildDirectory.get().asFile.toPath().toAbsolutePath().normalize()))
    require(Files.isDirectory(directory) && !Files.isSymbolicLink(directory))
    directory
}
fun ghidraOverlapEvent(directory: Path, event: String, detail: String = "") {
    Files.writeString(directory.resolve("publisher.jsonl"), groovy.json.JsonOutput.toJson(mapOf(
        "event" to event, "monotonicNs" to System.nanoTime(),
        "pid" to ProcessHandle.current().pid(), "detail" to detail,
    )) + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND)
}
if (ghidraOverlapEvidence.isPresent) {
    gradle.taskGraph.afterTask(org.gradle.api.Action<Task> {
        val task = this
        if (task.path == ":installDist") {
            Files.writeString(ghidraOverlapEvidence.get().resolve("task-outcomes.jsonl"),
                groovy.json.JsonOutput.toJson(mapOf("task" to task.path, "didWork" to task.state.didWork,
                    "skipped" to task.state.skipped, "skipMessage" to task.state.skipMessage,
                    "failure" to task.state.failure?.toString())) + "\n",
                StandardOpenOption.CREATE, StandardOpenOption.APPEND)
        }
    })
}
tasks.named<Sync>("installDist") {
    inputs.property("atomicGhidraBundlePublicationVersion", 1)
    preserve { include("libexec/ghidra", "libexec/ghidra/**") }
    eachFile { if (path.startsWith("libexec/ghidra/")) exclude() }
    if (ghidraOverlapEvidence.isPresent) {
        outputs.upToDateWhen { false }
        doFirst { ghidraOverlapEvent(ghidraOverlapEvidence.get(), "installDist-executing") }
    }
    doLast {
        val evidence = ghidraOverlapEvidence.orNull
        if (evidence != null) {
            ghidraOverlapEvent(evidence, "publisher-entry")
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(180)
            while (!Files.exists(evidence.resolve("publisher-release"))) {
                check(System.nanoTime() < deadline) { "Ghidra overlap publisher barrier timed out" }
                Thread.sleep(20)
            }
            ghidraOverlapEvent(evidence, "publication-start")
        }
        publishGhidraBundle(project(":ghidra-bridge").layout.buildDirectory.dir("bundle").get().asFile.toPath(),
            destinationDir.resolve("libexec/ghidra").toPath(), if (evidence == null) GhidraPublicationHooks() else
                GhidraPublicationHooks(
                    onPublished = { ghidraOverlapEvent(evidence, "replaced", it) },
                    onDeleted = { ghidraOverlapEvent(evidence, "deleted", it) },
                ))
        if (evidence != null) ghidraOverlapEvent(evidence, "publication-end")
    }
}

abstract class InstallWriterLockService : org.gradle.api.services.BuildService<org.gradle.api.services.BuildServiceParameters.None>, AutoCloseable {
    private val writer = AtomicInstallPublisher.Writer()
    fun acquire(root: Path) = writer.acquire(root)
    override fun close() = writer.close()
}
val installWriterLock = gradle.sharedServices.registerIfAbsent("installDistWriterLock", InstallWriterLockService::class) { maxParallelUsages = 1 }
fun installDigest(path: Path) = AtomicInstallPublisher.digest(path)

val compileAtomicInstallProbeAgent = tasks.register<org.gradle.api.tasks.compile.JavaCompile>("compileAtomicInstallProbeAgent") {
    group = "verification"
    source(layout.projectDirectory.file("src/test/java/decompengine/install/AtomicInstallProbeAgent.java"))
    classpath = files()
    options.release.set(21)
    javaCompiler.set(javaToolchains.compilerFor { languageVersion.set(JavaLanguageVersion.of(21)) })
    destinationDirectory.set(layout.buildDirectory.dir("atomic-install/agent-classes"))
    inputs.property("atomicProbeAgentVersion", 2)
}

val atomicInstallProbeAgentJar = tasks.register<Jar>("atomicInstallProbeAgentJar") {
    group = "verification"
    description = "Builds the test-only premain agent without application classes"
    dependsOn(compileAtomicInstallProbeAgent)
    archiveFileName.set("atomic-install-probe-agent.jar")
    destinationDirectory.set(layout.buildDirectory.dir("atomic-install"))
    from(compileAtomicInstallProbeAgent.flatMap { it.destinationDirectory }) { include("decompengine/install/AtomicInstallProbeAgent*.class") }
    manifest { attributes["Premain-Class"] = "decompengine.install.AtomicInstallProbeAgent" }
    inputs.file(layout.projectDirectory.file("src/test/java/decompengine/install/AtomicInstallProbeAgent.java"))
    inputs.property("atomicProbeAgentVersion", 2)
}

tasks.named<Sync>("installDist") {
    usesService(installWriterLock)
    val appJar = tasks.named<Jar>("jar")
    val launcherName = application.applicationName
    val protectedRoot = "lib"
    val referenceFiles = listOf(kotlinBootClasspathReference, gccBundledGhidraReference, llvmHostedWorkerClasspathReference)
    val protectedReferenceNames = referenceFiles.map { it.get().asFile.name }.toSet()
    dependsOn("startScripts", stageKotlinBootRuntime)
    inputs.property("atomicInstallPublicationPolicy", "fixed-path-v3")
    inputs.files(appJar.flatMap { it.archiveFile }, referenceFiles, tasks.named<org.gradle.jvm.application.tasks.CreateStartScripts>("startScripts").map { it.outputDir })
    inputs.dir(kotlinBootRuntimeDirectory)
    preserve {
        include("lib/*.jar", "bin/$launcherName", "bin/$launcherName.bat")
        protectedReferenceNames.forEach { include("lib/$it") }
    }
    eachFile {
        val p = relativePath.pathString
        if ((p.startsWith("lib/") && (p.substringAfter("lib/") in protectedReferenceNames || p.endsWith(".jar"))) || p == "bin/$launcherName" || p == "bin/$launcherName.bat") exclude()
    }
    doFirst {
        // This runs before Sync, including on a first install. The lock is keyed by destination,
        // not buildDir, and lives outside the tree Sync owns.
        installWriterLock.get().acquire(destinationDir.toPath().toAbsolutePath().normalize())
    }
    doLast {
        val destinationPath = destinationDir.toPath().toAbsolutePath().normalize()
        val installRoot = destinationPath.toRealPath()
        require(destinationPath == installRoot) { "installDist destination is not canonical: $destinationPath" }
        val lib = installRoot.resolve("lib")
        val bin = installRoot.resolve("bin")
        require(!Files.isSymbolicLink(lib) && !Files.isSymbolicLink(bin)) { "Protected destination directory is a symbolic link" }
        Files.createDirectories(lib)
        Files.createDirectories(bin)
        val stagedRuntimeRoot = kotlinBootRuntimeDirectory.get().asFile.toPath()
        val stagedRuntimeNames = Files.list(stagedRuntimeRoot).use { entries -> entries.map { it.fileName.toString() }.sorted().toList() }
        val appName = appJar.get().archiveFile.get().asFile.name
        val jarNames = stagedRuntimeNames
        require(appName in jarNames && jarNames.size == jarNames.toSet().size && jarNames.all { it.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,250}\\.jar")) }) { "Invalid or incomplete protected runtime JAR names" }
        val refs = referenceFiles.map { it.get().asFile.toPath() }
        val scripts = requireNotNull(tasks.named<org.gradle.jvm.application.tasks.CreateStartScripts>("startScripts").get().outputDir).toPath()
        val sources = linkedMapOf<String, Path>()
        stagedRuntimeNames.forEach { name ->
            val source = stagedRuntimeRoot.resolve(name).normalize()
            require(source.parent == stagedRuntimeRoot && Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(source)) { "Invalid staged runtime source: $source" }
            require(sources.put(name, source) == null) { "Duplicate staged JAR name $name" }
        }
        refs.forEach { p -> require(sources.put(p.fileName.toString(), p) == null) { "Protected reference name collides with runtime JAR: $p" } }
        val replacements = sources.entries.map { (name, source) ->
            val target = lib.resolve(name).normalize(); require(target.parent == lib && target.startsWith(installRoot))
            require(Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(source)) { "Protected source is not a regular file: $source" }
            require(Files.size(source) in 1..(512L * 1024 * 1024)) { "Protected source exceeds its bounded file size: $source" }
            require(Files.isDirectory(lib, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(lib)) { "Protected lib directory is not an owned real directory" }
            require(!Files.isSymbolicLink(target) && (!Files.exists(target, LinkOption.NOFOLLOW_LINKS) || Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS))) { "Invalid protected destination: $target" }
            val mode = if (Files.getFileStore(lib).supportsFileAttributeView("posix")) {
                if (name.endsWith(".jar")) PosixFilePermissions.fromString("rw-r--r--") else PosixFilePermissions.fromString("rw-r--r--")
            } else emptySet()
            val actualMode = if (mode.isEmpty()) emptySet() else mode
            AtomicInstallPublisher.Replacement(name, source, target, actualMode, Files.size(source), installDigest(source))
        }.toMutableList()
        require(replacements.sumOf { it.expectedLength } <= 4L * 1024 * 1024 * 1024) { "Protected runtime publication exceeds aggregate byte limit" }
        val appEntry = sources.getValue(appName)
        JarFile(appEntry.toFile(), false).use { jar -> require(jar.getEntry("decompengine/project/ProgramModelJson.class") != null) { "Application JAR is missing ProgramModelJson.class" } }
        val launchers = listOf(launcherName, "$launcherName.bat").map { name ->
            val source = scripts.resolve(name); require(Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS))
            val target = bin.resolve(name).normalize(); require(target.parent == bin && target.startsWith(installRoot))
            require(Files.isDirectory(bin, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(bin)) { "Protected bin directory is not an owned real directory" }
            require(!Files.isSymbolicLink(target) && (!Files.exists(target, LinkOption.NOFOLLOW_LINKS) || Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS))) { "Invalid protected destination: $target" }
            val mode = if (Files.getFileStore(bin).supportsFileAttributeView("posix") && name.endsWith(".bat").not()) PosixFilePermissions.fromString("rwxr-xr-x") else if (Files.getFileStore(bin).supportsFileAttributeView("posix")) PosixFilePermissions.fromString("rw-r--r--") else emptySet()
            AtomicInstallPublisher.Replacement(name, source, target, mode, Files.size(source), installDigest(source))
        }
        @Suppress("UNCHECKED_CAST")
        val testEvent = extensions.extraProperties.properties["atomicInstallTestEvent"] as? java.util.function.BiConsumer<String, Path>
        AtomicInstallPublisher.publish(installRoot, replacements + launchers, appName, object : AtomicInstallPublisher.IO() {
            override fun event(phase: String, path: Path) { testEvent?.accept(phase, path) }
        })
        destinationDir.resolve("libexec/ghidra").walkTopDown().filter { it.isFile }.forEach { file ->
            check(file.setLastModified(315532800000L)) { "Could not normalize installed Ghidra timestamp: $file" }
        }
        installWriterLock.get().close()
    }
}

val verifyAtomicApplicationPublication = tasks.register("verifyAtomicApplicationPublication") {
    usesService(installWriterLock)
    group = "verification"
    description = "Exercises the production protected-file publisher and writer lock without product compilation"
    outputs.upToDateWhen { false }
    doLast {
        // External build-control driver uses this lane to exercise the SAME BuildService on
        // separate Gradle processes/buildDirs. It never invokes Sync or compiles product code.
        @Suppress("UNCHECKED_CAST")
        val writerControl = extensions.extraProperties.properties["atomicWriterControl"] as? Map<String, String>
        if (writerControl != null) {
            val destination = Path.of(writerControl.getValue("destination"))
            installWriterLock.get().acquire(destination)
            Files.writeString(Path.of(writerControl.getValue("ready")), "locked\n", StandardOpenOption.CREATE_NEW)
            if (writerControl["failure"] == "true") error("injected writer task failure")
            val release = Path.of(writerControl.getValue("release"))
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(120)
            while (!Files.exists(release)) {
                check(System.nanoTime() < deadline) { "writer control barrier timeout" }
                Thread.sleep(20)
            }
            installWriterLock.get().close()
            return@doLast
        }
        val base = layout.buildDirectory.dir("atomic-install/publisher-controls").get().asFile.toPath().toAbsolutePath().normalize()
        AtomicInstallPublisher.directory(base)
        val root = Files.createTempDirectory(base, "run-")
        val passed = mutableListOf<String>()
        fun fixture(name: String): Pair<Path, List<AtomicInstallPublisher.Replacement>> {
            val install = root.resolve(name)
            AtomicInstallPublisher.Writer().use { it.acquire(install) }
            val sources = Files.createDirectory(root.resolve("$name-sources"))
            val replacements = listOf("dep.jar", "app.jar", "classpath-reference-v1.json", "launcher", "launcher.bat").map { entry ->
                val target = install.resolve(if (entry.startsWith("launcher")) "bin/$entry" else "lib/$entry")
                val source = Files.writeString(sources.resolve(entry), "new generation $entry")
                Files.writeString(target, "old generation $entry")
                val mode = PosixFilePermissions.fromString(if (entry == "launcher") "rwxr-xr-x" else "rw-r--r--")
                Files.setPosixFilePermissions(target, mode)
                AtomicInstallPublisher.Replacement(entry, source, target, mode, Files.size(source), installDigest(source))
            }
            return install to replacements
        }
        fun failure(name: String, io: AtomicInstallPublisher.IO, changed: Boolean = false) {
            val (install, replacements) = fixture(name)
            val before = replacements.associate { it.target to installDigest(it.target) }
            Files.writeString(install.resolve("lib/stale.jar"), "stale")
            val foreign = Files.writeString(install.resolve("lib/.install-foreign.tmp"), "not ours")
            var caught: Throwable? = null
            try { AtomicInstallPublisher.publish(install, replacements, "app.jar", io) } catch (t: IllegalStateException) { caught = t }
            check(caught != null) { "$name did not reject" }
            if (!changed) check(before.all { (path, digest) -> installDigest(path) == digest }) { "$name changed protected targets before publication" }
            else check(installDigest(replacements.first().target) == replacements.first().expectedSha256) { "$name did not reach a rename" }
            check(Files.readString(replacements.first { it.logicalName == "launcher" }.target).startsWith("old")) { "$name published launcher before closure validation" }
            check(Files.readString(foreign) == "not ours")
            listOf("lib", "bin").forEach { dir -> check(Files.list(install.resolve(dir)).use { it.filter { p -> p.fileName.toString().startsWith(".install-") && p != foreign }.count() } == 0L) }
            println("CONTROL $name PASS ${caught.message}")
            passed += name
        }
        failure("source-before-copy", object : AtomicInstallPublisher.IO() {
            override fun event(phase: String, path: Path) { if (phase == "source-before-copy") Files.writeString(path, "changed source") }
        })
        failure("source-after-copy", object : AtomicInstallPublisher.IO() {
            override fun event(phase: String, path: Path) { if (phase == "source-after-copy") Files.writeString(path, "changed source") }
        })
        failure("copy-failure", object : AtomicInstallPublisher.IO() {
            override fun copy(source: Path, target: Path) { Files.writeString(target, "partial"); throw IOException("injected copy") }
        })
        failure("file-force-failure", object : AtomicInstallPublisher.IO() {
            override fun forceFile(path: Path) { throw IOException("injected file force") }
        })
        failure("last-stage-file-force", object : AtomicInstallPublisher.IO() {
            private var count = 0
            override fun forceFile(path: Path) { if (++count == 5) throw IOException("injected last stage force"); super.forceFile(path) }
        })
        failure("corrupt-copy", object : AtomicInstallPublisher.IO() {
            override fun copy(source: Path, target: Path) { super.copy(source, target); Files.writeString(target, "corrupted stage") }
        })
        failure("unsupported-atomic-move", object : AtomicInstallPublisher.IO() {
            override fun move(source: Path, target: Path) { throw AtomicMoveNotSupportedException(source.toString(), target.toString(), "injected unsupported") }
        })
        failure("post-rename-directory-force", object : AtomicInstallPublisher.IO() {
            override fun forceDirectory(path: Path) { throw IOException("injected directory force") }
        }, changed = true)
        failure("stale-prune-failure", object : AtomicInstallPublisher.IO() {
            override fun prune(path: Path) { throw IOException("injected prune") }
        }, changed = true)
        failure("stale-closure-mismatch", object : AtomicInstallPublisher.IO() {
            override fun prune(path: Path) { /* simulate an unsuccessful deletion, caught by closure check */ }
        }, changed = true)
        failure("prune-directory-force", object : AtomicInstallPublisher.IO() {
            private var count = 0
            override fun forceDirectory(path: Path) { if (++count == 4) throw IOException("injected prune force"); super.forceDirectory(path) }
        }, changed = true)
        val (install, replacements) = fixture("success")
        Files.writeString(install.resolve("lib/stale.jar"), "stale")
        val events = mutableListOf<String>()
        val io = object : AtomicInstallPublisher.IO() {
            override fun event(phase: String, path: Path) { events += "$phase:${path.fileName}" }
        }
        // Actual first-install path as well as replacements, exact closure, modes and unchanged inode.
        replacements.forEach { Files.delete(it.target) }
        AtomicInstallPublisher.publish(install, replacements, "app.jar", io)
        check(!Files.exists(install.resolve("lib/stale.jar")))
        check(events.indexOf("lib-validated:lib") < events.indexOf("before-rename:launcher"))
        check(events.count { it.startsWith("staged:") } == replacements.size)
        check(events.indexOfLast { it.startsWith("staged:") } < events.indexOfFirst { it.startsWith("before-rename:") })
        check(events.filter { it.startsWith("published:") } == listOf("dep.jar", "app.jar", "classpath-reference-v1.json", "launcher", "launcher.bat").map { "published:$it" })
        val keys = replacements.associate { it.target to Files.readAttributes(it.target, BasicFileAttributes::class.java).fileKey() }
        AtomicInstallPublisher.publish(install, replacements, "app.jar")
        check(keys.all { (path, key) -> Files.readAttributes(path, BasicFileAttributes::class.java).fileKey() == key })
        replacements.forEach { Files.writeString(it.source, "next generation ${it.logicalName}") }
        val next = replacements.map { it.copy(expectedLength = Files.size(it.source), expectedSha256 = installDigest(it.source)) }
        AtomicInstallPublisher.publish(install, next, "app.jar")
        check(keys.all { (path, key) -> Files.readAttributes(path, BasicFileAttributes::class.java).fileKey() != key })
        passed += "first-install/replacement/no-update/order/closure/modes"
        val lockPath = AtomicInstallPublisher.prepare(install)
        AtomicInstallPublisher.Writer().use { writer ->
            writer.acquire(install)
            val started = System.nanoTime()
            var rejected = false
            try { AtomicInstallPublisher.Writer().use { it.acquire(install) } } catch (_: IllegalStateException) { rejected = true }
            check(rejected && System.nanoTime() - started < TimeUnit.SECONDS.toNanos(2))
            check(lockPath == AtomicInstallPublisher.prepare(install)) // independent of either build output
        }
        for (kind in listOf("failure", "cancellation")) {
            try { AtomicInstallPublisher.Writer().use { it.acquire(install); throw InterruptedException(kind) } } catch (_: InterruptedException) { }
            AtomicInstallPublisher.Writer().use { it.acquire(install) }
        }
        check(Files.exists(lockPath)) // stable lock inode is never unlinked
        passed += "writer-contention/release/cooperative-cancellation"
        val invalidLockRoot = root.resolve("invalid-lock")
        val invalidLock = AtomicInstallPublisher.prepare(invalidLockRoot)
        Files.createSymbolicLink(invalidLock, lockPath)
        var invalidLockRejected = false
        try { AtomicInstallPublisher.Writer().use { it.acquire(invalidLockRoot) } } catch (_: IllegalArgumentException) { invalidLockRejected = true }
        check(invalidLockRejected && Files.isSymbolicLink(invalidLock))
        passed += "symlink-lock-rejection"
        val badRoot = root.resolve("symlink-install")
        Files.createSymbolicLink(badRoot, install)
        var rejected = false
        try { AtomicInstallPublisher.Writer().use { it.acquire(badRoot) } } catch (_: IllegalArgumentException) { rejected = true }
        check(rejected)
        val (badInstall, badReplacements) = fixture("bad-target")
        Files.delete(badReplacements.first().target)
        Files.createSymbolicLink(badReplacements.first().target, badReplacements.first().source)
        rejected = false
        try { AtomicInstallPublisher.publish(badInstall, badReplacements, "app.jar") } catch (_: IllegalStateException) { rejected = true }
        check(rejected && Files.isSymbolicLink(badReplacements.first().target))
        val foreignWritable = Files.createDirectory(root.resolve("foreign-writable"))
        Files.setPosixFilePermissions(foreignWritable, PosixFilePermissions.fromString("rwxrwxr-x"))
        rejected = false
        try { AtomicInstallPublisher.Writer().use { it.acquire(foreignWritable.resolve("install")) } } catch (_: IllegalArgumentException) { rejected = true }
        check(rejected && !Files.exists(foreignWritable.resolve("install")))
        passed += "pre-Sync-symlink/foreign-write/target-rejection"
        Files.writeString(root.resolve("passed.txt"), passed.joinToString("\n", postfix = "\n"))
        println("publisher controls passed: ${passed.joinToString()}; evidence=$root")
        println("Separate process writer controls: scripts/test-atomic-install-controls.py --gradle-writers; installed/authority qualification remains a separate gate.")
    }
}

tasks.named("check") { dependsOn(verifyAtomicApplicationPublication) }

tasks.register("verifyGhidraDistributionArchives") {
    group = "verification"
    description = "Verifies complete bundled Ghidra file/directory inventory and modes in ZIP and TAR distributions"
    dependsOn("installDist", "distZip", "distTar")
    doLast {
        fun digest(input: java.io.InputStream): String {
            val hash = MessageDigest.getInstance("SHA-256")
            input.use { stream ->
                val buffer = ByteArray(65536)
                while (true) {
                    val count = stream.read(buffer)
                    if (count < 0) break
                    hash.update(buffer, 0, count)
                }
            }
            return hash.digest().joinToString("") { byte -> "%02x".format(byte) }
        }
        val staged = project(":ghidra-bridge").layout.buildDirectory.dir("bundle").get().asFile
        fun posixMode(path: Path): Int {
            val permissions = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
            var mode = 0
            if (PosixFilePermission.OWNER_READ in permissions) mode = mode or 0x100
            if (PosixFilePermission.OWNER_WRITE in permissions) mode = mode or 0x080
            if (PosixFilePermission.OWNER_EXECUTE in permissions) mode = mode or 0x040
            if (PosixFilePermission.GROUP_READ in permissions) mode = mode or 0x020
            if (PosixFilePermission.GROUP_WRITE in permissions) mode = mode or 0x010
            if (PosixFilePermission.GROUP_EXECUTE in permissions) mode = mode or 0x008
            if (PosixFilePermission.OTHERS_READ in permissions) mode = mode or 0x004
            if (PosixFilePermission.OTHERS_WRITE in permissions) mode = mode or 0x002
            if (PosixFilePermission.OTHERS_EXECUTE in permissions) mode = mode or 0x001
            return mode
        }
        val expectedDirectories = Files.walk(staged.toPath()).use { paths ->
            paths.filter { Files.isDirectory(it, LinkOption.NOFOLLOW_LINKS) }
                .map { staged.toPath().relativize(it).toString().replace(File.separatorChar, '/')
                    .ifEmpty { "." } }
                .toList().toSet()
        }
        val manifest = staged.resolve("bundle.sha256")
        val expected = manifest.readLines().associate { it.substring(66) to it.substring(0, 64) } +
            ("bundle.sha256" to digest(manifest.inputStream()))
        val prefix = "llm_bin_patch-$version/libexec/ghidra/"
        val reference = gccBundledGhidraReference.get().asFile
        val referenceSha256 = digest(reference.inputStream())
        val referencePath = "llm_bin_patch-$version/lib/${reference.name}"
        val installedReference = layout.buildDirectory
            .file("install/llm_bin_patch/lib/${reference.name}").get().asFile
        require(installedReference.isFile && digest(installedReference.inputStream()) == referenceSha256) {
            "installDist omitted or changed the bundled Ghidra deployment reference"
        }
        val archiveTrees = listOf(
            zipTree(tasks.named<Zip>("distZip").get().archiveFile),
            tarTree(tasks.named<Tar>("distTar").get().archiveFile),
        )
        val verification = mutableListOf<Map<String, Any>>()
        archiveTrees.forEachIndexed { archiveIndex, tree ->
            val observed = mutableSetOf<String>()
            val observedDirectories = mutableSetOf<String>()
            var referenceObserved = false
            tree.visit {
                if (!isDirectory && path == referencePath) {
                    require(!referenceObserved && digest(open()) == referenceSha256 && permissions.toUnixNumeric() == 0x1a4) {
                        "Distribution repeats or changes the bundled Ghidra deployment reference"
                    }
                    referenceObserved = true
                }
                if (isDirectory && (path == prefix.trimEnd('/') || path.startsWith(prefix))) {
                    val relative = if (path == prefix.trimEnd('/')) "."
                        else path.removePrefix(prefix).trimEnd('/').ifEmpty { "." }
                    require(observedDirectories.add(relative) && relative in expectedDirectories) {
                        "Unexpected or duplicate Ghidra archive directory: $relative"
                    }
                    val stagedDirectory = if (relative == ".") staged else staged.resolve(relative)
                    val actualMode = permissions.toUnixNumeric()
                    require(actualMode == posixMode(stagedDirectory.toPath())) {
                        "Lost Ghidra archive directory mode: $relative"
                    }
                    verification += mapOf("archive" to if (archiveIndex == 0) "zip" else "tar",
                        "type" to "directory", "path" to relative, "size" to size,
                        "mode" to actualMode, "lastModifiedMillis" to lastModified)
                }
                if (!isDirectory && path.startsWith(prefix)) {
                    val relative = path.removePrefix(prefix)
                    require(observed.add(relative) && relative in expected) { "Unexpected Ghidra archive member: $relative" }
                    val actualDigest = digest(open())
                    require(actualDigest == expected.getValue(relative)) { "Changed Ghidra archive member: $relative" }
                    val expectedMode = if (staged.resolve(relative).canExecute()) 0x1ed else 0x1a4
                    require(permissions.toUnixNumeric() == expectedMode) { "Lost Ghidra archive permissions: $relative" }
                    verification += mapOf("archive" to if (archiveIndex == 0) "zip" else "tar",
                        "type" to "file", "path" to relative, "size" to size,
                        "sha256" to actualDigest, "mode" to permissions.toUnixNumeric(),
                        "lastModifiedMillis" to lastModified)
                }
            }
            require(observed == expected.keys) { "Distribution omits bundled Ghidra files" }
            val implicitDirectories = expectedDirectories - observedDirectories
            require(implicitDirectories.isEmpty() || implicitDirectories == setOf(".")) {
                "Distribution omits bundled Ghidra directory entries: ${implicitDirectories.sorted().take(5)}"
            }
            if (implicitDirectories.isNotEmpty()) {
                val rootMode = posixMode(staged.toPath())
                require(rootMode == 0x1ed) { "Implicit TAR root directory mode is not normalized 0755" }
                verification += mapOf("archive" to if (archiveIndex == 0) "zip" else "tar",
                    "type" to "directory", "path" to ".", "size" to 0L,
                    "mode" to rootMode, "implicit" to true, "lastModifiedMillis" to 0L)
            }
            require(observedDirectories + implicitDirectories == expectedDirectories) {
                "Distribution directory inventory differs from staged bundle"
            }
            require(referenceObserved) { "Distribution omits the bundled Ghidra deployment reference" }
        }
        val report = layout.buildDirectory.file("reports/ghidra-distribution-archives.json").get().asFile
        report.parentFile.mkdirs()
        report.writeText(groovy.json.JsonOutput.toJson(mapOf("verified" to true, "entries" to verification,
            "files" to verification.filter { it["type"] == "file" },
            "directories" to verification.filter { it["type"] == "directory" },
            "directoryCounts" to verification.filter { it["type"] == "directory" }
                .groupingBy { it["archive"] }.eachCount())))
    }
}

// Compile only this probe against the installed runtime; unrelated test implementations
// and development main classes must not enter its compile or launch classpath.
val ghidraOverlapProbeSources = sourceSets.create("ghidraOverlapProbe")
kotlin.sourceSets.getByName("ghidraOverlapProbe").kotlin.apply {
    setSrcDirs(listOf("src/test/kotlin"))
    include("decompengine/project/InstalledGhidraOverlapProbe.kt")
}
dependencies {
    add(ghidraOverlapProbeSources.implementationConfigurationName,
        files(provider {
            fileTree(layout.buildDirectory.dir("install/llm_bin_patch/lib")) { include("*.jar") }
        }).builtBy("installDist"))
}
tasks.register("prepareGhidraInstallOverlapProbe") {
    group = "verification"
    description = "Builds the test-only probe and records the installed runtime launch inputs"
    dependsOn("installDist", ghidraOverlapProbeSources.classesTaskName)
    doLast {
        val report = layout.buildDirectory.file("ghidra-install-overlap-probe.json").get().asFile
        report.writeText(groovy.json.JsonOutput.toJson(mapOf(
            "java" to javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) }
                .get().executablePath.asFile.absolutePath,
            "gradleVersion" to gradle.gradleVersion,
            "kotlinVersion" to "2.4.0",
            "archive" to File(gradle.gradleUserHomeDir,
                "caches/decomp-ghidra/ghidra_12.1.3_PUBLIC_20260817.zip").absolutePath,
            "testClasses" to ghidraOverlapProbeSources.output.classesDirs.files.map { it.absolutePath },
        )))
    }
}

val verifyAnalysisIoHelperInstalled = tasks.register<JavaExec>("verifyAnalysisIoHelperInstalled") {
    group = "verification"
    description = "Exercises the real installed application JAR and its default native report endpoint"
    dependsOn("installDist", "testClasses")
    mainClass.set("decompengine.analysis.BoundedAnalysisArtifactStagingProcessTest\$InstalledReportProbe")
    // Installed application/dependency JARs precede test classes. Only dependency JARs enter from
    // the test configuration: neither development main classes nor development resources qualify.
    classpath = files(layout.buildDirectory.dir("install/llm_bin_patch/lib").map {
        fileTree(it.asFile) { include("*.jar") }
    }, sourceSets["test"].output.classesDirs,
        configurations.testRuntimeClasspath.map { entries -> entries.filter { it.isFile && it.extension == "jar" } })
    doFirst {
        val installed = layout.buildDirectory.dir("install/llm_bin_patch/libexec").get().asFile.toPath()
        val helper = installed.resolve("decomp-analysis-io-helper")
        val checksum = installed.resolve("decomp-analysis-io-helper.sha256")
        require(Files.isRegularFile(helper, LinkOption.NOFOLLOW_LINKS) && Files.size(helper) in 64L..(4L * 1024 * 1024))
        require(Files.isRegularFile(checksum, LinkOption.NOFOLLOW_LINKS) && Files.size(checksum) == 92L) {
            "installed analysis I/O helper checksum is missing or unbounded"
        }
        val helperSha256 = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(helper))
            .joinToString("") { "%02x".format(it) }
        require(Files.readString(checksum) == "$helperSha256  decomp-analysis-io-helper\n" &&
            Files.getPosixFilePermissions(checksum) == PosixFilePermissions.fromString("rw-r--r--")) {
            "installDist changed the analysis I/O helper checksum or permissions"
        }
        val fixture = layout.buildDirectory.dir("analysis-native-io-installed-check").get().asFile.toPath()
            .toAbsolutePath().normalize()
        val home = fixture.resolve("jvm-home")
        val scratch = fixture.resolve("jvm-tmp")
        listOf(fixture, home, scratch).forEach { Files.createDirectories(it) }
        systemProperties.remove("decompengine.analysis.io.helper")
        listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS").forEach { environment.remove(it) }
        environment("HOME", home.toString())
        environment("TMPDIR", scratch.toString())
        environment("XDG_CACHE_HOME", fixture.resolve("jvm-cache").toString())
        jvmArgs("-XX:-UsePerfData", "-XX:+ErrorFileToStderr", "-XX:-CreateCoredumpOnCrash",
            "-XX:-DumpReplayDataOnError", "-Djava.io.tmpdir=$scratch", "-Djna.tmpdir=$scratch", "-Duser.home=$home")
        setArgs(listOf(fixture.toString()))
    }
}

val verifyExportSupervisorInstalled = tasks.register<JavaExec>("verifyExportSupervisorInstalled") {
    group = "verification"
    description = "Authenticates the installed export supervisor from the installed JAR and supervises one worker"
    dependsOn("installDist", "testClasses")
    mainClass.set("decompengine.project.GhidraExportSupervisorTest\$InstalledProbe")
    // Installed application/dependency JARs precede test classes. Only dependency JARs enter from
    // the test configuration: neither development main classes nor development resources qualify.
    classpath = files(layout.buildDirectory.dir("install/llm_bin_patch/lib").map {
        fileTree(it.asFile) { include("*.jar") }
    }, sourceSets["test"].output.classesDirs,
        configurations.testRuntimeClasspath.map { entries -> entries.filter { it.isFile && it.extension == "jar" } })
    doFirst {
        val installed = layout.buildDirectory.dir("install/llm_bin_patch/libexec").get().asFile.toPath()
        val helper = installed.resolve("decomp-export-supervisor")
        val checksum = installed.resolve("decomp-export-supervisor.sha256")
        require(Files.isRegularFile(helper, LinkOption.NOFOLLOW_LINKS) && Files.size(helper) in 64L..(4L * 1024 * 1024))
        val helperSha256 = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(helper))
            .joinToString("") { "%02x".format(it) }
        require(Files.isRegularFile(checksum, LinkOption.NOFOLLOW_LINKS) &&
            Files.readString(checksum) == "$helperSha256  decomp-export-supervisor\n" &&
            Files.getPosixFilePermissions(checksum) == PosixFilePermissions.fromString("rw-r--r--") &&
            Files.getPosixFilePermissions(helper) == PosixFilePermissions.fromString("rwxr-xr-x")) {
            "installDist changed the export supervisor, its checksum or their permissions"
        }
        val fixture = layout.buildDirectory.dir("export-supervisor-installed-check").get().asFile.toPath()
            .toAbsolutePath().normalize()
        val home = fixture.resolve("jvm-home")
        val scratch = fixture.resolve("jvm-tmp")
        listOf(fixture, home, scratch).forEach { Files.createDirectories(it) }
        systemProperties.remove("decompengine.export.supervisor")
        listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS").forEach { environment.remove(it) }
        environment("HOME", home.toString())
        environment("TMPDIR", scratch.toString())
        jvmArgs("-XX:-UsePerfData", "-XX:+ErrorFileToStderr", "-XX:-CreateCoredumpOnCrash",
            "-XX:-DumpReplayDataOnError", "-Djava.io.tmpdir=$scratch", "-Duser.home=$home")
        setArgs(listOf(fixture.toString()))
    }
}

val verifyAcpGateHelperDistribution = tasks.register("verifyAcpGateHelperDistribution") {
    group = "verification"
    description = "Verifies that installDist contains the production ACP gate helper and digest"
    dependsOn(tasks.named("installDist"))

    doLast {
        val root = layout.buildDirectory.dir("install/llm_bin_patch/libexec").get().asFile.toPath()
        val installedHelper = root.resolve("decomp-acp-gate-helper")
        val installedChecksum = root.resolve("decomp-acp-gate-helper.sha256")
        require(Files.isRegularFile(installedHelper, LinkOption.NOFOLLOW_LINKS)) {
            "installDist omitted the production ACP gate helper"
        }
        require(Files.isExecutable(installedHelper)) {
            "installDist removed the ACP gate-helper executable mode"
        }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(Files.readAllBytes(installedHelper))
            .joinToString("") { byte -> "%02x".format(byte) }
        require(Files.readString(installedChecksum) == "$digest  decomp-acp-gate-helper\n") {
            "installed ACP gate-helper digest does not authenticate the installed bytes"
        }
    }
}

val verifyLlvmBehaviorHelperDistribution = tasks.register("verifyLlvmBehaviorHelperDistribution") {
    group = "verification"
    description = "Verifies that installDist preserves the static LLVM behavior helper and digest"
    dependsOn(tasks.named("installDist"))

    doLast {
        val root = layout.buildDirectory.dir("install/llm_bin_patch/libexec").get().asFile.toPath()
        val installedHelper = root.resolve("decomp-llvm-behavior-helper")
        val installedChecksum = root.resolve("decomp-llvm-behavior-helper.sha256")
        require(Files.isRegularFile(installedHelper, LinkOption.NOFOLLOW_LINKS)) {
            "installDist omitted the LLVM behavior helper"
        }
        require(Files.isExecutable(installedHelper)) {
            "installDist removed the LLVM behavior-helper executable mode"
        }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(Files.readAllBytes(installedHelper))
            .joinToString("") { byte -> "%02x".format(byte) }
        require(Files.readString(installedChecksum) == "$digest  decomp-llvm-behavior-helper\n") {
            "installed LLVM behavior-helper digest does not authenticate the installed bytes"
        }
    }
}

val verifyKotlinBootClasspathDistribution = tasks.register("verifyKotlinBootClasspathDistribution") {
    group = "verification"
    description = "Verifies the installed Kotlin BOOT JVM closure against its external reference"
    dependsOn(tasks.named("installDist"))

    doLast {
        val installedRoot = layout.buildDirectory.dir("install/llm_bin_patch/lib").get().asFile.toPath()
        val stagedRoot = kotlinBootRuntimeDirectory.get().asFile.toPath()
        val referenceName = kotlinBootClasspathReference.get().asFile.name
        val installedReference = installedRoot.resolve(referenceName)
        require(
            Files.isRegularFile(installedReference, LinkOption.NOFOLLOW_LINKS) &&
                Files.readAllBytes(installedReference)
                    .contentEquals(Files.readAllBytes(kotlinBootClasspathReference.get().asFile.toPath())),
        ) { "installDist omitted or changed the Kotlin BOOT class-path reference" }
        val installedLlvmReference = installedRoot.resolve(llvmHostedWorkerClasspathReference.get().asFile.name)
        require(
            Files.isRegularFile(installedLlvmReference, LinkOption.NOFOLLOW_LINKS) &&
                Files.readAllBytes(installedLlvmReference)
                    .contentEquals(Files.readAllBytes(llvmHostedWorkerClasspathReference.get().asFile.toPath())),
        ) { "installDist omitted or changed the LLVM hosted-worker class-path reference" }
        val stagedNames = Files.list(stagedRoot).use { stream ->
            stream.map { it.fileName.toString() }.sorted().toList()
        }
        val installedJarNames = Files.list(installedRoot).use { stream ->
            stream.filter { it.fileName.toString().endsWith(".jar") }
                .map { it.fileName.toString() }.sorted().toList()
        }
        require(installedJarNames == stagedNames) {
            "installDist Kotlin BOOT runtime JAR set differs from its staged reference"
        }
        stagedNames.forEach { name ->
            val staged = stagedRoot.resolve(name)
            val installed = installedRoot.resolve(name)
            require(
                Files.isRegularFile(installed, LinkOption.NOFOLLOW_LINKS) &&
                    Files.size(installed) == Files.size(staged) && sha256(installed) == sha256(staged),
            ) { "installDist changed Kotlin BOOT runtime entry $name" }
        }
    }
}

val verifyReconstructionNeutrality = tasks.register<Exec>("verifyReconstructionNeutrality") {
    group = "verification"
    description = "Checks declared generic surfaces and benchmark ownership without running project code"
    // The scanner includes untracked, nonignored sources and validates stale exceptions on every run.
    commandLine("python3", "-B", "scripts/check-generic-leakage.py")
    workingDir(rootDir)
}

tasks.named("check") {
    dependsOn(verifyReconstructionNeutrality)
    dependsOn(testFrontendAssetManifest)
    dependsOn(verifyPackagedWeb)
    dependsOn(verifyAcpGateHelperDistribution)
    dependsOn(verifyLlvmBehaviorHelperDistribution)
    dependsOn(verifyKotlinBootClasspathDistribution)
}

// Opt-in test-only wiring for #1799/#1530/#1551. No default lifecycle edge.
val acpMountIsolationNative = layout.buildDirectory.file("acp-mount-isolation-native/acp-mount-isolation-fixture")
val buildAcpMountIsolationFixtureNative = tasks.register<Exec>("buildAcpMountIsolationFixtureNative") {
    group = "verification"
    val source = layout.projectDirectory.file("src/test/c/acp_mount_isolation_fixture.c")
    inputs.file(source)
    outputs.file(acpMountIsolationNative)
    doFirst {
        acpMountIsolationNative.get().asFile.parentFile.mkdirs()
        environment("TMPDIR", acpMountIsolationNative.get().asFile.parentFile.absolutePath)
        commandLine("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            source.asFile.absolutePath, "-o", acpMountIsolationNative.get().asFile.absolutePath)
    }
}
val acpMountIsolationClasspath = layout.buildDirectory.file("acp-mount-isolation-native/test-runtime-classpath.txt")
val exportAcpMountIsolationFixtureClasspath = tasks.register("exportAcpMountIsolationFixtureClasspath") {
    dependsOn(tasks.named("testClasses"))
    inputs.files(sourceSets["test"].runtimeClasspath)
    outputs.file(acpMountIsolationClasspath)
    doLast {
        val output = acpMountIsolationClasspath.get().asFile
        output.parentFile.mkdirs()
        output.writeText(sourceSets["test"].runtimeClasspath.files.joinToString(File.pathSeparator) { it.absolutePath })
    }
}
tasks.register<Exec>("acpMountIsolationFixture") {
    group = "verification"
    description = "Explicit controlled-host-only synthetic mount isolation experiment"
    dependsOn(buildAcpMountIsolationFixtureNative, exportAcpMountIsolationFixtureClasspath)
    doFirst {
        commandLine("bash", "scripts/test-acp-mount-isolation.sh", "--run",
            "--native", acpMountIsolationNative.get().asFile.absolutePath,
            "--classpath-file", acpMountIsolationClasspath.get().asFile.absolutePath,
            "--java", javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) }
                .get().executablePath.asFile.absolutePath)
    }
}
val verifyAtomicGhidraBundlePublication = tasks.register("verifyAtomicGhidraBundlePublication") {
    group = "verification"
    doLast {
        val base = layout.buildDirectory.dir("1903-publication/fixture").get().asFile.toPath()
        if (Files.exists(base)) Files.walk(base).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
        val staged = base.resolve("staged")
        val installed = base.resolve("installed")
        Files.createDirectories(staged.resolve("a")); Files.createDirectories(staged.resolve("bin"))
        Files.createDirectories(staged.resolve("declared-empty/nested"))
        Files.setPosixFilePermissions(staged.resolve("declared-empty/nested"), PosixFilePermissions.fromString("rwx------"))
        Files.writeString(staged.resolve("a/x"), "fixture")
        Files.writeString(staged.resolve("bin/tool"), "tool")
        Files.setPosixFilePermissions(staged.resolve("bin/tool"), PosixFilePermissions.fromString("rwxr-xr-x"))
        fun manifest() { Files.writeString(staged.resolve("bundle.sha256"), listOf("a/x", "bin/tool").joinToString("") {
            "${sha256(staged.resolve(it))}  $it\n"
        }) }
        manifest()
        var assertions = 0
        fun verify(value: Boolean) { check(value); assertions++ }
        val published = mutableListOf<String>()
        publishGhidraBundle(staged, installed, GhidraPublicationHooks(onPublished = { published.add(it) }))
        verify(published == listOf("a/x", "bin/tool", "bundle.sha256"))
        verify(Files.isDirectory(installed.resolve("declared-empty/nested")))
        verify(Files.getPosixFilePermissions(installed.resolve("declared-empty/nested")) == PosixFilePermissions.fromString("rwxr-xr-x"))
        fun snapshot() = Files.walk(installed).use { paths -> paths.filter { Files.isRegularFile(it) }.toList().associate {
            installed.relativize(it).toString() to Triple(sha256(it), Files.readAttributes(it, BasicFileAttributes::class.java).fileKey(), Files.getLastModifiedTime(it))
        } }
        val first = snapshot(); published.clear()
        publishGhidraBundle(staged, installed, GhidraPublicationHooks(onPublished = { published.add(it) }))
        verify(published.isEmpty()); verify(snapshot() == first)
        verify(Files.isDirectory(installed.resolve("declared-empty/nested")))
        Files.writeString(installed.resolve("obsolete"), "obsolete")
        publishGhidraBundle(staged, installed)
        verify(snapshot() == first)
        Files.writeString(staged.resolve("a/x"), "changed")
        val before = snapshot()
        verify(runCatching { publishGhidraBundle(staged, installed) }.isFailure)
        verify(snapshot() == before)
        manifest()
        verify(runCatching { publishGhidraBundle(staged, installed, GhidraPublicationHooks(atomicMove = { a, b ->
            throw AtomicMoveNotSupportedException(a.toString(), b.toString(), "fixture")
        })) }.isFailure)
        verify(snapshot() == before)
        publishGhidraBundle(staged, installed)
        verify(sha256(installed.resolve("a/x")) == sha256(staged.resolve("a/x")))
        fun fullSnapshot(root: Path): Map<String, List<Any?>> = Files.walk(root).use { paths ->
            paths.toList().associate { path ->
                val a = Files.readAttributes(path, PosixFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                root.relativize(path).toString() to listOf(a.fileKey(), a.permissions(), a.owner(),
                    a.isDirectory, a.isRegularFile, a.isSymbolicLink, a.isOther,
                    if (a.isRegularFile) sha256(path) else if (a.isSymbolicLink) Files.readSymbolicLink(path).toString() else null)
            }
        }
        fun noTemps() = Files.walk(installed).use { paths ->
            paths.noneMatch { it.fileName.toString().startsWith(".ghidra-publication-") }
        }
        fun refusal(label: String, reason: String?, type: Class<out Throwable> = IllegalArgumentException::class.java,
                    hooks: GhidraPublicationHooks = GhidraPublicationHooks(), target: Path = installed) {
            val snapshot = fullSnapshot(installed)
            val error = runCatching { publishGhidraBundle(staged, target, hooks) }.exceptionOrNull()
            verify(error != null && type.isInstance(error) && (reason == null || error.message.orEmpty().contains(reason)))
            verify(fullSnapshot(installed) == snapshot)
            verify(noTemps())
            logger.lifecycle("control: $label")
        }
        val validManifest = Files.readAllBytes(staged.resolve("bundle.sha256"))
        val record = String(validManifest).lineSequence().first()
        listOf("missing entry" to "$record\n", "blank record" to (String(validManifest) + "\n"),
            "duplicate" to (String(validManifest) + "$record\n"),
            "traversal" to (record.take(66) + "../escape\n"),
            "absolute" to (record.take(66) + "/escape\n")).forEach { (label, text) ->
            Files.writeString(staged.resolve("bundle.sha256"), text)
            refusal(label, when(label) { "missing entry" -> "Staged inventory mismatch"; "blank record" -> "Invalid manifest record"; "duplicate" -> "Duplicate record"; else -> "Failed requirement" })
        }
        Files.write(staged.resolve("bundle.sha256"), byteArrayOf(0xc3.toByte(), 0x28))
        refusal("malformed UTF8", null, MalformedInputException::class.java)
        Files.write(staged.resolve("bundle.sha256"), validManifest)
        val outside = base.resolve("outside")
        Files.writeString(outside, "independent target")
        Files.createSymbolicLink(installed.resolve("link"), outside.toAbsolutePath())
        refusal("symlink target", "Unsafe bundle entry")
        verify(Files.readString(outside) == "independent target")
        Files.delete(installed.resolve("link"))
        val linked = base.resolve("linked")
        Files.createSymbolicLink(linked, installed.toAbsolutePath())
        refusal("linked ancestor", "Unsafe ancestor", target = linked.resolve("nested"))
        Files.delete(linked)
        val fifo = installed.resolve("fifo")
        val process = ProcessBuilder("mkfifo", fifo.toString()).start()
        check(process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0)
        refusal("FIFO", "Unsafe bundle entry")
        Files.delete(fifo)
        Files.createSymbolicLink(staged.resolve("link"), outside.toAbsolutePath())
        refusal("staged symlink", "Unsafe bundle entry")
        Files.delete(staged.resolve("link"))
        refusal("wrong owner", "Unexpected bundle owner", hooks = GhidraPublicationHooks(
            expectedOwner = object : UserPrincipal { override fun getName() = "synthetic-wrong-owner" }))
        Files.delete(installed.resolve("a/x")); Files.createDirectory(installed.resolve("a/x"))
        refusal("file directory conflict", "File/directory conflict")
        Files.delete(installed.resolve("a/x")); publishGhidraBundle(staged, installed)
        Files.delete(installed.resolve("declared-empty/nested"))
        Files.writeString(installed.resolve("declared-empty/nested"), "directory conflict")
        refusal("declared empty directory conflicts with file", "File/directory conflict")
        Files.delete(installed.resolve("declared-empty/nested")); Files.createDirectory(installed.resolve("declared-empty/nested"))
        Files.writeString(staged.resolve("a/x"), "atomic unsupported")
        manifest()
        refusal("unsupported atomic move", "synthetic unsupported", AtomicMoveNotSupportedException::class.java,
            GhidraPublicationHooks(atomicMove = { a, b -> throw AtomicMoveNotSupportedException(a.toString(), b.toString(), "synthetic unsupported") }))
        publishGhidraBundle(staged, installed)
        Files.createDirectories(installed.resolve("empty/nested"))
        Files.writeString(installed.resolve("obsolete"), "old")
        Files.writeString(installed.resolve(".ghidra-publication-stale.tmp"), "stale")
        Files.writeString(staged.resolve("a/x"), "ordered x")
        Files.writeString(staged.resolve("bin/tool"), "ordered tool")
        manifest()
        val events = mutableListOf<String>()
        publishGhidraBundle(staged, installed, GhidraPublicationHooks(
            onPublished = { events.add("publish:$it") }, onDeleted = { events.add("delete:$it") }))
        verify(events.take(3) == listOf("publish:a/x", "publish:bin/tool", "publish:bundle.sha256"))
        verify(events.drop(3).toSet() == setOf("delete:obsolete", "delete:.ghidra-publication-stale.tmp"))
        verify(!Files.exists(installed.resolve("empty")))
        verify(fullSnapshot(installed).keys == setOf("", "a", "a/x", "bin", "bin/tool", "bundle.sha256",
            "declared-empty", "declared-empty/nested"))
        verify(Files.getPosixFilePermissions(installed.resolve("bin/tool")) == PosixFilePermissions.fromString("rwxr-xr-x"))
        verify(Files.getPosixFilePermissions(installed.resolve("a/x")) == PosixFilePermissions.fromString("rw-r--r--"))
        logger.lifecycle("control: changed manifest publication and cleanup ordering, inventory and modes")
        Files.writeString(staged.resolve("a/x"), "authenticated first")
        Files.writeString(staged.resolve("bin/tool"), "authenticated second")
        manifest()
        val oldTool = sha256(installed.resolve("bin/tool"))
        val oldManifest = sha256(installed.resolve("bundle.sha256"))
        val mutation = runCatching { publishGhidraBundle(staged, installed, GhidraPublicationHooks(onPublished = {
            if (it == "a/x") Files.writeString(staged.resolve("bin/tool"), "unauthenticated mutation")
        })) }.exceptionOrNull()
        verify(mutation is IllegalArgumentException && mutation.message.orEmpty().contains("Staged entry changed"))
        verify(sha256(installed.resolve("a/x")) == sha256(staged.resolve("a/x")))
        verify(sha256(installed.resolve("bin/tool")) == oldTool && sha256(installed.resolve("bundle.sha256")) == oldManifest)
        verify(noTemps())
        logger.lifecycle("control: staged mutation refuses changed bytes after earlier atomic publication")
        val oldBytes = ByteArray(8 * 1024 * 1024) { (it * 31).toByte() }
        val newBytes = ByteArray(oldBytes.size) { (it * 17 + 7).toByte() }
        Files.write(staged.resolve("a/x"), oldBytes); manifest(); publishGhidraBundle(staged, installed)
        val oldHash = sha256(installed.resolve("a/x"))
        val oldKey = Files.readAttributes(installed.resolve("a/x"), BasicFileAttributes::class.java).fileKey()
        Files.write(staged.resolve("a/x"), newBytes); manifest()
        val newHash = sha256(staged.resolve("a/x"))
        val ready = CountDownLatch(1)
        val start = CountDownLatch(1)
        val moved = CountDownLatch(1)
        val executor = Executors.newSingleThreadExecutor()
        Files.newInputStream(installed.resolve("a/x")).use { held ->
            val reader = executor.submit<List<String>> {
                val hashes = mutableListOf(sha256(installed.resolve("a/x")))
                ready.countDown()
                check(start.await(30, TimeUnit.SECONDS))
                repeat(16) { hashes.add(sha256(installed.resolve("a/x"))) }
                check(moved.await(30, TimeUnit.SECONDS))
                hashes.add(sha256(installed.resolve("a/x")))
                hashes
            }
            try {
                check(ready.await(30, TimeUnit.SECONDS))
                publishGhidraBundle(staged, installed, GhidraPublicationHooks(atomicMove = { a, b ->
                    if (b == installed.toAbsolutePath().resolve("a/x")) start.countDown()
                    Files.move(a, b, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                    if (b == installed.toAbsolutePath().resolve("a/x")) moved.countDown()
                }))
                verify(held.readAllBytes().contentEquals(oldBytes))
                val hashes = reader.get(30, TimeUnit.SECONDS)
                verify(hashes.first() == oldHash && hashes.last() == newHash && hashes.all { it == oldHash || it == newHash })
                verify(sha256(installed.resolve("a/x")) == newHash)
                verify(Files.readAttributes(installed.resolve("a/x"), BasicFileAttributes::class.java).fileKey() != oldKey)
            } finally {
                start.countDown(); moved.countDown(); reader.cancel(true); executor.shutdownNow()
                check(executor.awaitTermination(30, TimeUnit.SECONDS))
            }
        }
        verify(noTemps())
        logger.lifecycle("control: 8MiB held stream and concurrent fresh opens, post-publication hash and inode")
        Files.setPosixFilePermissions(staged.resolve("a/x"), PosixFilePermissions.fromString("rw-r----x"))
        val distributionMode = PosixFilePermissions.fromString(
            if (staged.resolve("a/x").toFile().canExecute()) "rwxr-xr-x" else "rw-r--r--")
        publishGhidraBundle(staged, installed)
        verify(Files.getPosixFilePermissions(installed.resolve("a/x")) == distributionMode)
        logger.lifecycle("control: executable mode matches distribution access semantics")
        logger.lifecycle("source SHA-256: ${sha256(project.file("build.gradle.kts").toPath())}")
        logger.lifecycle("verifyAtomicGhidraBundlePublication: $assertions assertions passed")
    }
}
tasks.named("check") { dependsOn(verifyAtomicGhidraBundlePublication) }
