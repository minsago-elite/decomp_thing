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
                val artifacts = configuration.incoming.artifactView { lenient(false) }.artifacts.artifacts
                val modules = artifacts.map { it.id.componentIdentifier }
                    .filterIsInstance<org.gradle.api.artifacts.component.ModuleComponentIdentifier>()
                    .map { "${it.group}:${it.module}:${it.version}" }.toSortedSet()
                val digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(modules.joinToString("\n").toByteArray()).joinToString("") { "%02x".format(it) }
                println("resolved $projectPath ${configuration.name}: ${artifacts.size} files, " +
                    "${modules.size} modules, module digest ${digest.take(16)}")
            }
        }
    }
}
