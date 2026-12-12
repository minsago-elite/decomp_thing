// Make a repository built by scripts/build-gradle-verified-repository.py the only
// plugin and dependency repository of this build (#2044).
//
// The repository holds only artifacts whose SHA-256 matches
// gradle/verification-metadata.xml, in Maven layout. Gradle reads every POM,
// Gradle Module file and jar from it directly, so the dependency graph comes only
// from those bytes, and strict dependency verification checks each one again when
// it is used. Gradle does not cache artifacts from a file repository, so no
// serialized resolution metadata from elsewhere takes part. Run
// scripts/gradle-verification-metadata.py validate-repository first.
val verifiedRepository = System.getenv("DECOMP_GRADLE_VERIFIED_REPOSITORY")
    ?: throw GradleException("DECOMP_GRADLE_VERIFIED_REPOSITORY must name the verified repository")
val verifiedRepositoryRoot = File(verifiedRepository)
if (!verifiedRepositoryRoot.isAbsolute || verifiedRepositoryRoot.canonicalFile != verifiedRepositoryRoot ||
    !verifiedRepositoryRoot.resolve("verified-repository.sha256").isFile) {
    throw GradleException("Verified Gradle repository must be a canonical absolute directory with its manifest: $verifiedRepository")
}

fun RepositoryHandler.useOnlyVerifiedRepository() {
    clear()
    maven {
        name = "DecompVerifiedRepository"
        url = verifiedRepositoryRoot.toURI()
        // The repository holds only pinned files. Gradle pins a module's .module
        // file, not the POM that would point to it, so look for .module first.
        metadataSources {
            gradleMetadata()
            mavenPom()
        }
    }
}

settingsEvaluated {
    pluginManagement.repositories.useOnlyVerifiedRepository()
    dependencyResolutionManagement.repositories.useOnlyVerifiedRepository()
}
