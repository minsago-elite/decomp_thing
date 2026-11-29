package decompengine.project

import java.nio.file.Path

/** Local compilation policy, selected by a registered reconstruction profile. */
internal interface ModuleCompilationPolicy {
    val id: String
    /** Whether exact-source, bounded diagnostics may be offered as informational next-attempt context. */
    val providesCompilerFeedback: Boolean get() = false
    fun command(profile: ReconstructionProfile, sourcePath: String): List<String>
    fun validate(projectDir: Path, sourcePath: String, profile: ReconstructionProfile,
        buildStage: ContinuationBuildStage? = null): ModuleCompilationEvidence
}

/** Registration is application-owned; profile data cannot supply executable policy code. */
internal object ReconstructionCompilationPolicies {
    fun resolve(profile: ReconstructionProfile): ModuleCompilationPolicy =
        ReconstructionAdapters.resolve(profile).compilation
}
