// Strictly resolve every resolvable configuration of every project (#2044).
//
// Gradle's --write-verification-metadata generator resolves through lenient
// artifact views, so a resolution failure there does not fail the build. This
// task resolves the same configurations without leniency, so a missing or
// failing artifact, or a dependency verification failure, fails the build.
allprojects {
    val resolvable = configurations.matching { it.isCanBeResolved }
    val projectPath = path
    tasks.register("resolveAllConfigurations") {
        group = "verification"
        description = "Resolves every resolvable configuration without leniency"
        doLast {
            resolvable.sortedBy { it.name }.forEach { configuration ->
                val files = configuration.incoming.artifactView { lenient(false) }.files.files
                println("resolved $projectPath ${configuration.name}: ${files.size} files")
            }
        }
    }
}
