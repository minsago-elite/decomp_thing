import org.gradle.api.artifacts.Configuration
import org.gradle.api.artifacts.component.ComponentIdentifier
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedDependencyResult
import java.security.MessageDigest

fun coordinate(id: ComponentIdentifier, root: ComponentIdentifier): String = when (id) {
    root -> "root"
    is ModuleComponentIdentifier -> "${id.group}:${id.module}:${id.version}"
    is ProjectComponentIdentifier -> "project ${id.buildTreePath}"
    else -> throw GradleException("Unexpected component identifier ${id.displayName}")
}

fun sha256(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().buffered().use { input ->
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            digest.update(buffer, 0, count)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

// Include BOMs, plugin markers, constraints, resolved edges and external file
// bytes. The SHA-256 of each complete report is compared to the committed one.
fun graph(configuration: Configuration, hashes: MutableMap<File, String>): String {
    val records = sortedSetOf<String>()
    val resolution = configuration.incoming.resolutionResult
    val root = resolution.rootComponent.get().id
    for (component in resolution.allComponents) {
        records += "component\t${coordinate(component.id, root)}"
        for (edge in component.dependencies) {
            check(edge is ResolvedDependencyResult) { "Unresolved dependency ${edge.requested}" }
            records += listOf(if (edge.isConstraint) "constraint" else "dependency",
                coordinate(component.id, root), edge.requested.displayName, coordinate(edge.selected.id, root),
                edge.resolvedVariant.displayName).joinToString("\t")
        }
    }
    for (artifact in configuration.incoming.artifactView { lenient(false) }.artifacts.artifacts) {
        val id = artifact.id.componentIdentifier
        if (id is ModuleComponentIdentifier) {
            records += listOf("file", coordinate(id, root), artifact.file.name,
                hashes.getOrPut(artifact.file) { sha256(artifact.file) }).joinToString("\t")
        }
    }
    return records.joinToString("\n", postfix = "\n")
}

allprojects {
    val projectConfigurations = configurations.matching { it.isCanBeResolved }
    val scriptClasspath = buildscript.configurations.getByName("classpath")
    val output = providers.environmentVariable("DECOMP_GRADLE_RESOLUTION_REPORT")
    val label = if (path == ":") "root" else path.drop(1).replace(':', '.')
    tasks.register("resolveAllConfigurations") {
        group = "verification"
        doLast {
            val hashes = mutableMapOf<File, String>()
            val configs = projectConfigurations.associateBy { it.name } + ("buildscript.classpath" to scriptClasspath)
            for ((name, configuration) in configs.toSortedMap()) {
                val report = graph(configuration, hashes)
                if (output.isPresent) {
                    val directory = File(output.get(), label)
                    directory.mkdirs()
                    directory.resolve("$name.tsv").writeText(report)
                }
                println("resolved $label $name")
            }
        }
    }
}
