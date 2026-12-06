package decompengine.project

import decompengine.acp.LinuxDescriptor
import decompengine.acp.LinuxFilesystemSyscalls
import decompengine.repair.RepairBudgetExceededException
import decompengine.repair.RepairIndexLayout
import decompengine.repair.RepairIndexProfile
import decompengine.repair.RepairEntityEvidence
import decompengine.repair.RepairEntityFact
import decompengine.repair.RepairEvidenceFacts
import decompengine.repair.RepairEvidenceOrigin
import decompengine.repair.RepairEntityRelation
import decompengine.repair.RepairEvidenceEntityKind
import decompengine.repair.RepairEvidenceRelationKind
import decompengine.repair.RepairDeclarationEvidence
import decompengine.repair.RepairDefinitionEvidence
import decompengine.repair.RepairBuildEvidence
import decompengine.repair.RepairEvidenceUncertainty
import decompengine.repair.RepairEvidenceUncertaintyReason
import decompengine.repair.RepairFailureOwnership
import decompengine.repair.RepairModuleEvidence
import decompengine.repair.RepairResourceBudget
import decompengine.repair.canonicalJson
import decompengine.repair.CompileFailure
import decompengine.repair.RepairValidationStrategy
import decompengine.repair.RepairValidationAssurance
import decompengine.repair.RepairCandidateValidationOutcome
import decompengine.repair.RepairCandidateValidationRequest
import decompengine.repair.readStableRegularFile
import decompengine.repair.StableRegularFileAbsentException
import decompengine.repair.openRepairRootDirectory
import decompengine.repair.repairDescriptorPath
import decompengine.validation.BehaviorComparisonReport
import decompengine.validation.ProcessInput
import decompengine.validation.SandboxUnavailableException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.TreeMap
import java.util.TreeSet
import kotlin.io.path.pathString

/**
 * Adapter for generated C/Make projects. All C syntax, suffix, directory, build-evidence, and entry
 * symbol conventions live here rather than in the reusable repair/revision implementation.
 */
object GeneratedCRepairIndexProfile : RepairIndexProfile by DescriptorGeneratedCRepairIndexProfile(
    GeneratedCMakeReconstructionProfile.descriptor,
) {
    /** Index policy only; production runtime admission and qualification remain separate. */
    fun forProfile(profile: ReconstructionProfile): RepairIndexProfile = DescriptorGeneratedCRepairIndexProfile(profile)
}

private class DescriptorGeneratedCRepairIndexProfile(private val profile: ReconstructionProfile) : RepairIndexProfile {
    override fun reconstructionProfile(): ReconstructionProfile = profile
    private val sourcePolicy = GeneratedCRepairSourcePolicy(profile)
    private val buildDefinition = sourcePolicy.buildDefinition
    private val sharedInterface = profile.layout.declaration("shared-interface").materialize()
    private val planRelative = profile.layout.declaration("module-plan-evidence").materialize()
    private val modelRelative = profile.layout.declaration("program-model-evidence").materialize()

    override fun profileId(): String = profile.id
    override fun validateSourceContent(path: String, bytes: ByteArray) {
        GeneratedCEvidenceCarrier.rejectCarrierContent(bytes, "generated-C repair input $path")
    }

    override fun configurationSha256(): String = configurationSha256(RepairResourceBudget())
    override fun configurationSha256(budget: RepairResourceBudget): String = sha256(
        ("generated-c-repair-index-v10\n" + profile.sha256 + "\n" + budget.canonicalJson() + "\n")
            .toByteArray(Charsets.UTF_8),
    )

    override fun authorizesRecoveryLayout(
        sourcePaths: List<String>,
        editablePaths: List<String>,
        budget: RepairResourceBudget,
    ): Boolean = sourcePolicy.authorizesRecoveryLayout(sourcePaths, editablePaths, budget)

    override fun resolve(projectRoot: Path, budget: RepairResourceBudget): RepairIndexLayout =
        resolveLayout(projectRoot, budget, discoverSourcePaths(projectRoot, budget), null)

    override fun resolveForRecovery(
        projectRoot: Path,
        budget: RepairResourceBudget,
        sourcePaths: List<String>,
        editablePaths: List<String>,
        readSource: (String) -> ByteArray,
    ): RepairIndexLayout {
        require(sourcePolicy.authorizesRecoveryLayout(sourcePaths, editablePaths, budget)) {
            "generated C recovery source view is not authorized"
        }
        return resolveLayout(projectRoot, budget, sourcePaths, readSource).also {
            require(it.editablePaths == editablePaths)
        }
    }

    override fun verifyEvidenceUnchanged(projectRoot: Path, budget: RepairResourceBudget, layout: RepairIndexLayout) {
        val observed = readIndexEvidence(projectRoot, layout.sourcePaths.toSet(), budget).facts
        val stored = layout.evidenceFacts
        val documentRoles = setOf("module-plan", "program-model")
        val expected = RepairEvidenceFacts(
            origins = stored.origins.filter { it.documentRole in documentRoles },
            entities = stored.entities.filter { it.origin.documentRole in documentRoles },
            relations = stored.relations.filter { it.origin.documentRole in documentRoles },
            declarations = stored.declarations.filter { it.origin.documentRole in documentRoles },
            definitions = stored.definitions.filter { it.origin.documentRole in documentRoles },
            uncertainties = stored.uncertainties.filterNot { it.category.startsWith("build-target") },
        )
        require(observed == expected) {
            "generated C plan/model evidence changed while dependency evidence was indexed"
        }
    }

    private fun resolveLayout(
        projectRoot: Path,
        budget: RepairResourceBudget,
        sourcePaths: List<String>,
        readSource: ((String) -> ByteArray)?,
    ): RepairIndexLayout {
        val editable = sourcePaths.filterTo(TreeSet()) {
            sourcePolicy.isEditable(it)
        }
        require(editable.isNotEmpty()) { "generated C project has no editable source inputs" }
        val evidence = readIndexEvidence(projectRoot, sourcePaths.toSet(), budget)
        val modules = evidence.modules.map { module ->
            val internal = listOf(profile.layout.declaration("module-private-interface")
                .materialize(mapOf("module" to module.id))).filter { it in sourcePaths }
            RepairModuleEvidence(
                id = module.id,
                ownedPaths = (listOf(module.sourcePath, module.headerPath) + internal)
                    .filter { it in sourcePaths }.distinct().sorted(),
                dependencyContextPaths = listOf(module.headerPath).filter { it in sourcePaths },
                entityIds = (module.functionIds + module.globalIds + module.typeIds).distinct().sorted(),
            )
        }.sortedBy { it.id }
        val entities = buildList {
            evidence.functions.forEach { function ->
                add(
                    RepairEntityEvidence(
                        id = function.id,
                        relevanceTokens = listOf(function.id, function.name).distinct().sorted(),
                        dependencyEntityIds = (function.calls + function.referencedGlobals).distinct().sorted(),
                    ),
                )
            }
            evidence.globals.forEach { global ->
                add(
                    RepairEntityEvidence(
                        id = global.id,
                        relevanceTokens = listOf(global.id, global.name).distinct().sorted(),
                    ),
                )
            }
            evidence.types.forEach { type ->
                add(RepairEntityEvidence(id = type.id, relevanceTokens = listOf(type.id)))
            }
        }.sortedBy { it.id }
        val ownershipRecords = modules.flatMap { module -> module.entityIds.map { it to module.id } }
        val ownerByEntity = ownershipRecords.toMap()
        require(
            ownershipRecords.size == entities.size &&
                ownerByEntity.keys == entities.mapTo(hashSetOf()) { it.id },
        ) {
            "generated C module ownership does not exactly match program-model entities"
        }
        val explicitlyOwnedPaths = modules.flatMapTo(hashSetOf()) { it.ownedPaths }
        val shared = listOf(buildDefinition, sharedInterface).filter { it in sourcePaths }.sorted()
        // The build definition is already committed by the complete source-revision digest.
        // Keep the semantic index content-independent so an authorized build-file candidate
        // does not look like a change to static model/plan evidence during installation.
        val buildDefinitionOrigin = null
        val sharedSet = shared.toHashSet()
        val fallbackModules = TreeMap<String, String>()
        sourcePaths.filter { it !in explicitlyOwnedPaths && it !in sharedSet }.forEach { path ->
            fallbackModules[path] = generatedCUnplannedModuleId(path)
        }
        // These target identities and source memberships come from the generated-C profile's
        // renderer contract and the already-admitted source/module inventory. Do not infer them
        // from Make/Ninja text or confuse the produced artifact with a target. Target dependency
        // edges remain unknown unless a future admitted contract records them explicitly.
        val entrypointPath = profile.layout.declaration("entrypoint-implementation").materialize()
        val hasPairedPlanAndModel = evidence.hasPairedPlanAndModel
        val generatedEntrypointParticipates = hasPairedPlanAndModel &&
            evidence.functions.none { safeCName(it.name) == "main" }
        val buildSources = if (hasPairedPlanAndModel) {
            (evidence.modules.map { it.sourcePath } + listOf(entrypointPath).filter { generatedEntrypointParticipates })
                .distinct().sorted()
        } else {
            emptyList()
        }
        val buildTargets = when (profile.adapterConfiguration.getValue("build-system").single()) {
            "gnu-make" -> listOf("all", "build/reconstructed")
            "ninja" -> listOf("build/reconstructed")
            else -> emptyList()
        }
        val sourcePathsByTarget = if (buildSources.isEmpty()) emptyMap() else buildTargets.associateWith { buildSources }
        val missingGeneratedEntrypointUncertainty = if (
            generatedEntrypointParticipates && entrypointPath !in sourcePaths
        ) {
            listOf(
                RepairEvidenceUncertainty(
                    entrypointPath,
                    "build-target-source-availability",
                    RepairEvidenceUncertaintyReason.EVIDENCE_NOT_CAPTURED,
                ),
            )
        } else {
            emptyList()
        }
        return RepairIndexLayout(
            sourcePaths = sourcePaths,
            editablePaths = editable.toList(),
            modules = modules,
            entities = entities,
            sharedContextPaths = shared,
            sharedInvalidationPaths = shared.filter { it in editable },
            pathDependencies = deriveIncludes(projectRoot, sourcePaths.toSet(), budget, readSource),
            fallbackModuleIdsByPath = fallbackModules,
            behaviorRootModuleIds = fallbackModules
                .filterKeys { it.endsWith(".c") }
                .values
                .distinct()
                .sorted(),
            behaviorRootEntityIds = evidence.functions.filter {
                it.name in profile.adapterConfiguration.getValue("entry-symbol-candidates")
            }.map { it.id }.sorted(),
            evidenceFacts = RepairEvidenceFacts(
                origins = evidence.facts.origins + listOfNotNull(buildDefinitionOrigin),
                entities = evidence.facts.entities,
                relations = evidence.facts.relations,
                declarations = evidence.facts.declarations,
                definitions = evidence.facts.definitions,
                buildEvidence = evidence.facts.buildEvidence + RepairBuildEvidence(
                    buildDefinitionPath = buildDefinition,
                    origin = buildDefinitionOrigin,
                    explicitTargets = buildTargets,
                    sourcePathsByTarget = sourcePathsByTarget,
                ),
                uncertainties = evidence.facts.uncertainties + missingGeneratedEntrypointUncertainty +
                    RepairEvidenceUncertainty(
                        buildDefinition,
                        "build-target-dependencies",
                        RepairEvidenceUncertaintyReason.RELATIONSHIP_NOT_ESTABLISHED,
                        buildDefinitionOrigin,
                    ),
            ),
        )
    }

    override fun failureOwnership(
        projectRoot: Path,
        sourceRevisionSha256: String,
        budget: RepairResourceBudget,
    ): RepairFailureOwnership = observeFailureOwnership(projectRoot, sourceRevisionSha256, sourceRevisionSha256, budget)

    override fun observeFailureOwnership(
        projectRoot: Path,
        workingRevisionSha256: String,
        indexBasisSourceRevisionSha256: String,
        budget: RepairResourceBudget,
    ): RepairFailureOwnership {
        val relative = "reports/build_contract.json"
        val payload = try {
            readStableRegularFile(projectRoot, relative, budget.maximumIndexEvidenceBytes).bytes
        } catch (_: StableRegularFileAbsentException) {
            return RepairFailureOwnership()
        }
        val contractOrigin = RepairEvidenceOrigin("build-contract", sha256(payload), BUILD_CONTRACT_SCHEMA_VERSION, "/failedOwners")
        val root = Json.parseToJsonElement(decodeGeneratedCText(payload, relative)).jsonObject
        require(root.requiredInt("schemaVersion", relative) == BUILD_CONTRACT_SCHEMA_VERSION) {
            "unsupported generated C build-contract schemaVersion"
        }
        require(root.requiredBoolean("sourceStableDuringBuild", relative)) {
            "generated C build-contract source was not stable during validation"
        }
        val contractRevision = root.requiredBoundedString("sourceRevisionSha256", relative, 64)
        require(contractRevision.matches(Regex("[0-9a-f]{64}"))) {
            "generated C build-contract source revision digest is malformed"
        }
        require(contractRevision == workingRevisionSha256 || contractRevision == indexBasisSourceRevisionSha256) {
            "generated C build-contract source revision does not match the working or indexed source revision"
        }
        val moduleElements = root.requiredArray("modules", relative)
        val failedOwnerElements = root.requiredArray("failedOwners", relative)
        if (moduleElements.size > budget.maximumIndexedModules) {
            throw RepairBudgetExceededException(
                "generated C build-contract has ${moduleElements.size} modules; " +
                    "limit=${budget.maximumIndexedModules}",
            )
        }
        if (failedOwnerElements.size > budget.maximumContextModules) {
            throw RepairBudgetExceededException(
                "generated C build-contract has ${failedOwnerElements.size} failed owners; " +
                    "limit=${budget.maximumContextModules}",
            )
        }
        val declaredModuleIds = moduleElements.map { element ->
            val module = element.jsonObject
            module.requiredBoundedString("id", relative, MAXIMUM_EVIDENCE_IDENTIFIER_CHARACTERS)
        }
        require(declaredModuleIds == declaredModuleIds.distinct().sorted()) {
            "generated C build-contract module IDs must be unique and sorted"
        }
        val owners = failedOwnerElements.map { element ->
            element.requiredBoundedString(relative, MAXIMUM_EVIDENCE_IDENTIFIER_CHARACTERS)
        }
        require(owners == owners.distinct().sorted()) {
            "generated C build-contract failed owners must be unique and sorted"
        }
        require(owners.all { it in declaredModuleIds || it in SHARED_BUILD_OWNERS }) {
            "generated C build-contract references an undeclared failed owner"
        }
        return RepairFailureOwnership(
            moduleIds = owners.filterNot { it in SHARED_BUILD_OWNERS },
            includesSharedContext = owners.any { it in SHARED_BUILD_OWNERS },
            evidenceOrigin = contractOrigin,
            evidenceSourceRevisionSha256 = contractRevision,
        )
    }

    override fun diagnosticEvidence(hint: String): String {
        val relevant = hint.lineSequence().filter(DIAGNOSTIC_FAILURE::containsMatchIn).toList()
        return if (relevant.isEmpty()) hint else relevant.joinToString("\n")
    }

    private data class PlannedModule(
        val id: String,
        val sourceIndex: Int,
        val sourcePath: String,
        val headerPath: String,
        val functionIds: List<String>,
        val globalIds: List<String>,
        val typeIds: List<String>,
    )
    private data class ProgramFunction(
        val id: String,
        val name: String,
        val sourceIndex: Int,
        val status: String,
        val prototype: String,
        val hasBody: Boolean,
        val calls: List<String>,
        val referencedGlobals: List<String>,
    )
    private data class ProgramGlobal(val id: String, val name: String, val sourceIndex: Int, val status: String, val type: String, val hasInitializer: Boolean)
    private data class ProgramType(val id: String, val sourceIndex: Int, val status: String, val declaration: String)
    private data class GeneratedCIndexEvidence(
        val modules: List<PlannedModule>,
        val functions: List<ProgramFunction>,
        val globals: List<ProgramGlobal>,
        val types: List<ProgramType>,
        val hasPairedPlanAndModel: Boolean,
        val facts: RepairEvidenceFacts,
    )

    private fun readIndexEvidence(
        root: Path,
        sourcePaths: Set<String>,
        budget: RepairResourceBudget,
    ): GeneratedCIndexEvidence {
        val planBytes = readOptionalEvidence(root, planRelative, budget.maximumIndexEvidenceBytes)
        val remaining = budget.maximumIndexEvidenceBytes - (planBytes?.size?.toLong() ?: 0L)
        val modelBytes = readOptionalEvidence(root, modelRelative, remaining)
        require((planBytes == null) == (modelBytes == null)) {
            "generated C repair indexing requires module-plan and program-model evidence together"
        }
        if (planBytes == null) return GeneratedCIndexEvidence(
            emptyList(), emptyList(), emptyList(), emptyList(), false,
            RepairEvidenceFacts(uncertainties = listOf(
                RepairEvidenceUncertainty("program-model", "semantic-index", RepairEvidenceUncertaintyReason.EVIDENCE_NOT_CAPTURED),
                RepairEvidenceUncertainty("module-plan", "ownership", RepairEvidenceUncertaintyReason.EVIDENCE_NOT_CAPTURED),
            )),
        )
        val planRoot = Json.parseToJsonElement(decodeGeneratedCText(planBytes, planRelative)).jsonObject
        planRoot.requireExactKeys(PLAN_ROOT_KEYS, planRelative)
        val planSchemaVersion = planRoot.requiredInt("schemaVersion", planRelative)
        require(planSchemaVersion in setOf(LEGACY_PLAN_SCHEMA_VERSION, PLAN_SCHEMA_VERSION)) {
            "unsupported generated C module-plan schemaVersion"
        }
        val moduleElements = planRoot.requiredArray("modules", planRelative)
        if (moduleElements.size > budget.maximumIndexedModules) {
            throw RepairBudgetExceededException(
                "generated C module plan has ${moduleElements.size} modules; limit=${budget.maximumIndexedModules}",
            )
        }
        val cycleElements = planRoot.requiredArray("dependencyCycles", planRelative)
        if (cycleElements.size > budget.maximumIndexedModules) {
            throw RepairBudgetExceededException(
                "generated C module plan has ${cycleElements.size} dependency cycles; " +
                    "limit=${budget.maximumIndexedModules}",
            )
        }

        // Share canonical model admission: bounded chunks/depth, strict duplicate keys and
        // eager evidence budgets before retaining subsequent globals or oversized payloads.
        val modelRoot = parseCheckpointedProgramModelJson(requireNotNull(modelBytes).inputStream()) { }
        modelRoot.requireExactKeys(MODEL_ROOT_KEYS, modelRelative)
        val modelSchemaVersion = modelRoot.requiredInt("schemaVersion", modelRelative)
        require(modelSchemaVersion in 1..4) {
            "unsupported generated C program-model schemaVersion"
        }
        fun modelKeys(legacyKeys: Set<String>): Set<String> = if (modelSchemaVersion == 1) legacyKeys
            else legacyKeys - "status" + setOf("extractionStatus", "recoveryAssessment")
        fun JsonObject.requireExtractionStatus() {
            val field = if (modelSchemaVersion == 1) "status" else "extractionStatus"
            require(requiredBoundedString(field, modelRelative, evidenceIdentifierLimit(budget)) in
                setOf("recovered", "partial", "failed", "synthetic")) { "unsupported model extraction status" }
            if (modelSchemaVersion >= 2) {
                require(requiredBoundedString("recoveryAssessment", modelRelative, evidenceIdentifierLimit(budget)) == "unassessed") {
                    "extracted model cannot supply a scored recovery assessment"
                }
            }
        }
        modelRoot.requiredBoundedString(
            "inputSha256",
            modelRelative,
            evidenceIdentifierLimit(budget),
        )
        val functionElements = modelRoot.requiredArray("functions", modelRelative)
        val globalElements = modelRoot.requiredArray("globals", modelRelative)
        val typeElements = modelRoot.requiredArray("types", modelRelative)
        val entityCount = Math.addExact(Math.addExact(functionElements.size, globalElements.size), typeElements.size)
        if (entityCount > budget.maximumIndexedEntities) {
            throw RepairBudgetExceededException(
                "generated C model has $entityCount indexed entities; limit=${budget.maximumIndexedEntities}",
            )
        }
        val identifierLimit = evidenceIdentifierLimit(budget)
        val textLimit = evidenceTextLimit(budget)
        var structuralEntries = 0L
        var dependencyReferences = 0L
        fun chargeStructural(count: Int, subject: String) {
            structuralEntries = chargeBoundedCount(
                structuralEntries,
                count,
                budget.maximumDependencyEdges,
                "$subject structural entries",
            )
        }
        fun chargeDependencies(count: Int) {
            dependencyReferences = chargeBoundedCount(
                dependencyReferences,
                count,
                budget.maximumDependencyEdges,
                "generated C dependency references",
            )
        }

        moduleElements.forEach { element ->
            val module = element.jsonObject
            module.requireExactKeys(
                if (planSchemaVersion == PLAN_SCHEMA_VERSION) PLAN_MODULE_KEYS else LEGACY_PLAN_MODULE_KEYS,
                "$planRelative module",
            )
            module.requiredBoundedString("id", planRelative, identifierLimit)
            module.requiredBoundedString("sourcePath", planRelative, identifierLimit)
            module.requiredBoundedString("headerPath", planRelative, identifierLimit)
            val functionIds = module.requiredArray("functionIds", planRelative)
            val globalIds = module.requiredArray("globalIds", planRelative)
            val typeIds = if (planSchemaVersion == PLAN_SCHEMA_VERSION) {
                module.requiredArray("typeIds", planRelative)
            } else {
                JsonArray(emptyList())
            }
            val boundaryEvidence = module.requiredArray("boundaryEvidence", planRelative)
            chargeStructural(functionIds.size, "generated C module function ownership")
            chargeStructural(globalIds.size, "generated C module global ownership")
            chargeStructural(typeIds.size, "generated C module type ownership")
            chargeStructural(boundaryEvidence.size, "generated C module boundary evidence")
            functionIds.preflightStringElements(planRelative, identifierLimit)
            globalIds.preflightStringElements(planRelative, identifierLimit)
            typeIds.preflightStringElements(planRelative, identifierLimit)
            boundaryEvidence.preflightStringElements(planRelative, textLimit, allowBlank = true)
        }
        cycleElements.forEach { element ->
            val cycle = element.jsonArray
            chargeStructural(cycle.size, "generated C dependency cycles")
            cycle.preflightStringElements(planRelative, identifierLimit)
        }
        functionElements.forEach { element ->
            val function = element.jsonObject
            function.requireExactKeys(modelKeys(MODEL_FUNCTION_KEYS), "$modelRelative function")
            function.requiredBoundedString("id", modelRelative, identifierLimit)
            function.requiredBoundedString("name", modelRelative, identifierLimit)
            function.requiredBoundedString("address", modelRelative, identifierLimit)
            function.requiredBoundedString("prototype", modelRelative, textLimit)
            function.requireExtractionStatus()
            val calls = function.requiredArray("calls", modelRelative)
            val referencedGlobals = function.requiredArray("referencedGlobals", modelRelative)
            val strings = function.requiredArray("strings", modelRelative)
            chargeStructural(calls.size, "generated C function calls")
            chargeStructural(referencedGlobals.size, "generated C global references")
            chargeStructural(strings.size, "generated C string references")
            chargeDependencies(calls.size)
            chargeDependencies(referencedGlobals.size)
            calls.preflightStringElements(modelRelative, identifierLimit)
            referencedGlobals.preflightStringElements(modelRelative, identifierLimit)
            strings.preflightStringElements(modelRelative, textLimit, allowBlank = true)
            function.requireNullableBoundedString("decompiledC", modelRelative, textLimit, allowBlank = true)
        }
        val byteEvidenceBudget = ReferencedDataByteEvidenceJson.Budget()
        globalElements.forEach { element ->
            val global = element.jsonObject
            global.requireExactKeys(modelKeys(MODEL_GLOBAL_KEYS) +
                if (modelSchemaVersion >= 3) setOf("byteEvidence") else emptySet(), "$modelRelative global")
            if (modelSchemaVersion >= 3) {
                ReferencedDataByteEvidenceJson.parseForModel(global.getValue("byteEvidence"), modelSchemaVersion, byteEvidenceBudget)
            }
            global.requiredBoundedString("id", modelRelative, identifierLimit)
            global.requiredBoundedString("name", modelRelative, identifierLimit)
            global.requiredBoundedString("address", modelRelative, identifierLimit)
            global.requiredBoundedString("type", modelRelative, textLimit)
            global.requireNullableBoundedString("initializer", modelRelative, textLimit, allowBlank = true)
            global.requireExtractionStatus()
        }
        typeElements.forEach { element ->
            val type = element.jsonObject
            type.requireExactKeys(modelKeys(MODEL_TYPE_KEYS), "$modelRelative type")
            type.requiredBoundedString("id", modelRelative, identifierLimit)
            type.requiredBoundedString("declaration", modelRelative, textLimit)
            type.requireNullableBoundedString("sourceAddress", modelRelative, identifierLimit)
            type.requireExtractionStatus()
        }

        val modules = moduleElements.mapIndexed { sourceIndex, element ->
            val module = element.jsonObject
            val functionIds = module.requiredArray("functionIds", planRelative)
                .boundedUniqueStrings(planRelative, identifierLimit, "generated C module function IDs")
            val globalIds = module.requiredArray("globalIds", planRelative)
                .boundedUniqueStrings(planRelative, identifierLimit, "generated C module global IDs")
            val typeIds = if (planSchemaVersion == PLAN_SCHEMA_VERSION) {
                module.requiredArray("typeIds", planRelative)
                    .boundedUniqueStrings(planRelative, identifierLimit, "generated C module type IDs")
            } else {
                emptyList()
            }
            PlannedModule(
                id = module.requiredBoundedString("id", planRelative, identifierLimit),
                sourceIndex = sourceIndex,
                sourcePath = normalizedProfilePath(
                    module.requiredBoundedString("sourcePath", planRelative, identifierLimit),
                ),
                headerPath = normalizedProfilePath(
                    module.requiredBoundedString("headerPath", planRelative, identifierLimit),
                ),
                functionIds = functionIds,
                globalIds = globalIds,
                typeIds = typeIds,
            )
        }.also { parsed ->
            requireUniqueValues(parsed.map { it.id }, "generated C module IDs")
            parsed.forEach { module ->
                require(module.sourcePath in sourcePaths &&
                    module.sourcePath == profile.layout.declaration("module-implementation")
                        .materialize(mapOf("module" to module.id))) {
                    "generated C module source is not its declared discovered input: ${module.sourcePath}"
                }
                require(module.headerPath in sourcePaths &&
                    module.headerPath == profile.layout.declaration("module-interface")
                        .materialize(mapOf("module" to module.id))) {
                    "generated C module header is not its declared discovered input: ${module.headerPath}"
                }
            }
        }
        val plannedModuleIds = modules.mapTo(hashSetOf()) { it.id }
        cycleElements.forEach { element ->
            val cycle = element.jsonArray.boundedUniqueStrings(
                planRelative,
                identifierLimit,
                "generated C dependency-cycle module IDs",
            )
            require(cycle.all { it in plannedModuleIds }) {
                "generated C dependency cycle references an unknown module"
            }
        }
        val functions = functionElements.mapIndexed { sourceIndex, element ->
            val function = element.jsonObject
            ProgramFunction(
                id = function.requiredBoundedString("id", modelRelative, identifierLimit),
                name = function.requiredBoundedString("name", modelRelative, identifierLimit),
                sourceIndex = sourceIndex,
                status = function.requiredBoundedString(
                    if (modelSchemaVersion == 1) "status" else "extractionStatus",
                    modelRelative,
                    identifierLimit,
                ),
                prototype = function.requiredBoundedString("prototype", modelRelative, textLimit),
                hasBody = function["decompiledC"]?.let { it !is JsonNull && it.jsonPrimitive.content.isNotBlank() } == true,
                calls = function.requiredArray("calls", modelRelative)
                    .boundedUniqueStrings(modelRelative, identifierLimit, "generated C function calls"),
                referencedGlobals = function.requiredArray("referencedGlobals", modelRelative)
                    .boundedUniqueStrings(modelRelative, identifierLimit, "generated C global references"),
            )
        }.also { parsed ->
            requireUniqueValues(parsed.map { it.id }, "generated C function IDs")
        }
        val globals = globalElements.mapIndexed { sourceIndex, element ->
            val global = element.jsonObject
            ProgramGlobal(
                id = global.requiredBoundedString("id", modelRelative, identifierLimit),
                name = global.requiredBoundedString("name", modelRelative, identifierLimit),
                sourceIndex = sourceIndex,
                status = global.requiredBoundedString(
                    if (modelSchemaVersion == 1) "status" else "extractionStatus",
                    modelRelative,
                    identifierLimit,
                ),
                type = global.requiredBoundedString("type", modelRelative, textLimit),
                hasInitializer = global["initializer"]?.let { it !is JsonNull && it.jsonPrimitive.content.isNotBlank() } == true,
            )
        }.also { parsed ->
            requireUniqueValues(parsed.map { it.id }, "generated C global IDs")
        }
        val types = typeElements.mapIndexed { sourceIndex, element ->
            ProgramType(
                id = element.jsonObject.requiredBoundedString("id", modelRelative, identifierLimit),
                sourceIndex = sourceIndex,
                status = element.jsonObject.requiredBoundedString(
                    if (modelSchemaVersion == 1) "status" else "extractionStatus",
                    modelRelative,
                    identifierLimit,
                ),
                declaration = element.jsonObject.requiredBoundedString("declaration", modelRelative, textLimit),
            )
        }.also { parsed ->
            requireUniqueValues(parsed.map { it.id }, "generated C type IDs")
        }
        val functionIds = functions.mapTo(hashSetOf()) { it.id }
        val globalIds = globals.mapTo(hashSetOf()) { it.id }
        functions.forEach { function ->
            require(function.calls.all { it in functionIds }) { "generated C function calls an unknown function" }
            require(function.referencedGlobals.all { it in globalIds }) {
                "generated C function references an unknown global"
            }
        }
        val sortedModules = modules.sortedBy { it.id }
        val sortedFunctions = functions.sortedBy { it.id }
        val sortedGlobals = globals.sortedBy { it.id }
        val sortedTypes = if (planSchemaVersion == PLAN_SCHEMA_VERSION) types.sortedBy { it.id } else emptyList()
        val planHash = sha256(planBytes)
        val modelDocument = requireNotNull(modelBytes)
        val modelHash = sha256(modelDocument)
        val origins = mutableListOf(
            RepairEvidenceOrigin("module-plan", planHash, planSchemaVersion, "/"),
            RepairEvidenceOrigin("program-model", modelHash, modelSchemaVersion, "/"),
        )
        val entities = mutableListOf<RepairEntityFact>()
        val relations = mutableListOf<RepairEntityRelation>()
        val declarations = mutableListOf<RepairDeclarationEvidence>()
        val definitions = mutableListOf<RepairDefinitionEvidence>()
        val uncertainty = mutableListOf<RepairEvidenceUncertainty>()
        sortedModules.forEach { module ->
            val origin = RepairEvidenceOrigin("module-plan", planHash, planSchemaVersion, "/modules/${module.sourceIndex}")
            origins += origin
            entities += RepairEntityFact("module:${module.id}", RepairEvidenceEntityKind.MODULE, null, origin)
            (module.functionIds + module.globalIds + module.typeIds).forEach { entityId ->
                relations += RepairEntityRelation(RepairEvidenceRelationKind.MODULE_OWNS, "module:${module.id}", entityId, origin)
            }
        }
        sortedFunctions.forEach { function ->
            val origin = RepairEvidenceOrigin("program-model", modelHash, modelSchemaVersion, "/functions/${function.sourceIndex}")
            val prototypeOrigin = origin.copy(locator = "${origin.locator}/prototype")
            val bodyOrigin = origin.copy(locator = "${origin.locator}/decompiledC")
            val callsOrigin = origin.copy(locator = "${origin.locator}/calls")
            val globalsOrigin = origin.copy(locator = "${origin.locator}/referencedGlobals")
            origins += origin
            origins += listOf(prototypeOrigin, bodyOrigin, callsOrigin, globalsOrigin)
            val status = function.status
            entities += RepairEntityFact(function.id, RepairEvidenceEntityKind.FUNCTION, status, origin)
            declarations += RepairDeclarationEvidence(function.id, "recovered-prototype", prototypeOrigin)
            if (function.hasBody) definitions += RepairDefinitionEvidence(function.id, "recovered-body", bodyOrigin)
            else uncertainty += RepairEvidenceUncertainty(function.id, "definition", RepairEvidenceUncertaintyReason.EVIDENCE_NOT_CAPTURED, bodyOrigin)
            uncertainty += RepairEvidenceUncertainty(function.id, "source-location", RepairEvidenceUncertaintyReason.SOURCE_LOCATION_UNAVAILABLE, origin)
            uncertainty += RepairEvidenceUncertainty(function.id, "recovery", RepairEvidenceUncertaintyReason.RECOVERY_UNASSESSED, origin)
            function.calls.forEach { target -> relations += RepairEntityRelation(RepairEvidenceRelationKind.CALLS, function.id, target, callsOrigin) }
            function.referencedGlobals.forEach { target -> relations += RepairEntityRelation(RepairEvidenceRelationKind.REFERENCES_GLOBAL, function.id, target, globalsOrigin) }
        }
        sortedGlobals.forEach { global ->
            val origin = RepairEvidenceOrigin("program-model", modelHash, modelSchemaVersion, "/globals/${global.sourceIndex}")
            val typeOrigin = origin.copy(locator = "${origin.locator}/type")
            val initializerOrigin = origin.copy(locator = "${origin.locator}/initializer")
            origins += origin
            origins += listOf(typeOrigin, initializerOrigin)
            entities += RepairEntityFact(global.id, RepairEvidenceEntityKind.GLOBAL, global.status, origin)
            declarations += RepairDeclarationEvidence(global.id, "global-type", typeOrigin)
            if (global.hasInitializer) definitions += RepairDefinitionEvidence(global.id, "recovered-initializer", initializerOrigin)
            else uncertainty += RepairEvidenceUncertainty(global.id, "definition", RepairEvidenceUncertaintyReason.EVIDENCE_NOT_CAPTURED, initializerOrigin)
            uncertainty += RepairEvidenceUncertainty(global.id, "source-location", RepairEvidenceUncertaintyReason.SOURCE_LOCATION_UNAVAILABLE, origin)
            uncertainty += RepairEvidenceUncertainty(global.id, "recovery", RepairEvidenceUncertaintyReason.RECOVERY_UNASSESSED, origin)
        }
        sortedTypes.forEach { type ->
            val origin = RepairEvidenceOrigin("program-model", modelHash, modelSchemaVersion, "/types/${type.sourceIndex}")
            val declarationOrigin = origin.copy(locator = "${origin.locator}/declaration")
            val sourceAddressOrigin = origin.copy(locator = "${origin.locator}/sourceAddress")
            origins += origin
            origins += listOf(declarationOrigin, sourceAddressOrigin)
            entities += RepairEntityFact(type.id, RepairEvidenceEntityKind.TYPE, type.status, origin)
            declarations += RepairDeclarationEvidence(type.id, "type-declaration", declarationOrigin)
            uncertainty += RepairEvidenceUncertainty(
                type.id, "definition", RepairEvidenceUncertaintyReason.EVIDENCE_NOT_CAPTURED, declarationOrigin,
            )
            // A decompiler address is not an authenticated location in the current source tree.
            uncertainty += RepairEvidenceUncertainty(type.id, "source-location", RepairEvidenceUncertaintyReason.SOURCE_LOCATION_UNAVAILABLE, sourceAddressOrigin)
            uncertainty += RepairEvidenceUncertainty(type.id, "recovery", RepairEvidenceUncertaintyReason.RECOVERY_UNASSESSED, origin)
        }
        val facts = RepairEvidenceFacts(origins, entities, relations, declarations, definitions, uncertainties = uncertainty)
        return GeneratedCIndexEvidence(sortedModules, sortedFunctions, sortedGlobals, sortedTypes, true, facts)
    }

    private fun chargeBoundedCount(current: Long, addition: Int, limit: Long, subject: String): Long {
        if (addition.toLong() > limit - current) {
            throw RepairBudgetExceededException("$subject exceed $limit entries")
        }
        return current + addition
    }

    private fun evidenceIdentifierLimit(budget: RepairResourceBudget): Int =
        minOf(MAXIMUM_EVIDENCE_IDENTIFIER_CHARACTERS, budget.maximumIndexEvidenceBytes.toInt())

    private fun evidenceTextLimit(budget: RepairResourceBudget): Int =
        minOf(MAXIMUM_EVIDENCE_TEXT_CHARACTERS, budget.maximumIndexEvidenceBytes.toInt())

    private fun JsonObject.requireExactKeys(expected: Set<String>, subject: String) {
        require(keys == expected) {
            "$subject has an incompatible generated C evidence shape; " +
                "missing=${expected - keys} unexpected=${keys - expected}"
        }
    }

    private fun JsonObject.requiredArray(name: String, subject: String): JsonArray =
        requireNotNull(this[name]) { "$subject is missing $name" }.jsonArray

    private fun JsonObject.requiredInt(name: String, subject: String): Int {
        val primitive = this[name]?.jsonPrimitive
            ?: throw IllegalArgumentException("$subject is missing integer $name")
        if (primitive.isString) throw IllegalArgumentException("$subject has non-integer $name")
        return primitive.intOrNull ?: throw IllegalArgumentException("$subject is missing integer $name")
    }

    private fun JsonObject.requiredBoolean(name: String, subject: String): Boolean {
        val primitive = this[name]?.jsonPrimitive
            ?: throw IllegalArgumentException("$subject is missing boolean $name")
        if (primitive.isString) throw IllegalArgumentException("$subject has non-boolean $name")
        return primitive.booleanOrNull ?: throw IllegalArgumentException("$subject is missing boolean $name")
    }

    private fun JsonObject.requiredBoundedString(name: String, subject: String, maximumCharacters: Int): String =
        requireNotNull(this[name]) { "$subject is missing $name" }
            .requiredBoundedString(subject, maximumCharacters)

    private fun JsonElement.requiredBoundedString(
        subject: String,
        maximumCharacters: Int,
        allowBlank: Boolean = false,
    ): String {
        val primitive = jsonPrimitive
        require(primitive.isString) { "$subject contains a non-string evidence value" }
        val value = primitive.content
        require(allowBlank || value.isNotBlank()) { "$subject contains a blank evidence string" }
        if (value.length > maximumCharacters) {
            throw RepairBudgetExceededException(
                "$subject contains a ${value.length}-character string; limit=$maximumCharacters",
            )
        }
        return value
    }

    private fun JsonObject.requireNullableBoundedString(
        name: String,
        subject: String,
        maximumCharacters: Int,
        allowBlank: Boolean = false,
    ) {
        val element = requireNotNull(this[name]) { "$subject is missing $name" }
        if (element !is JsonNull) element.requiredBoundedString(subject, maximumCharacters, allowBlank)
    }

    private fun JsonArray.preflightStringElements(
        subject: String,
        maximumCharacters: Int,
        allowBlank: Boolean = false,
    ) {
        forEach { it.requiredBoundedString(subject, maximumCharacters, allowBlank) }
    }

    private fun JsonArray.boundedUniqueStrings(
        subject: String,
        maximumCharacters: Int,
        label: String,
    ): List<String> {
        val values = map { it.requiredBoundedString(subject, maximumCharacters) }
        requireUniqueValues(values, label)
        return values.sorted()
    }

    private fun requireUniqueValues(values: List<String>, label: String) {
        val observed = HashSet<String>(values.size)
        require(values.all(observed::add)) { "$label must be unique" }
    }

    private fun readOptionalEvidence(root: Path, relative: String, maximumBytes: Long): ByteArray? {
        if (!Files.exists(root.resolve(relative), LinkOption.NOFOLLOW_LINKS)) return null
        if (maximumBytes <= 0) {
            throw RepairBudgetExceededException("generated C index evidence exceeds its byte budget")
        }
        return readStableRegularFile(root, relative, maximumBytes).bytes
    }

    private fun discoverSourcePaths(root: Path, budget: RepairResourceBudget): List<String> {
        val paths = TreeSet<String>()
        val seenEntries = HashSet<String>()
        val seenDirectories = HashSet<String>()
        var entries = 0
        var directories = 0
        fun countEntry(relative: String) {
            if (!seenEntries.add(relative)) return
            entries = Math.addExact(entries, 1)
            if (entries > budget.maximumDiscoveryEntries) {
                throw RepairBudgetExceededException(
                    "generated C discovery exceeds ${budget.maximumDiscoveryEntries} entries at $relative",
                )
            }
        }
        fun countDirectory(relative: String, depth: Int) {
            require(depth <= budget.maximumDiscoveryDepth) {
                "generated C discovery exceeds depth ${budget.maximumDiscoveryDepth} at $relative"
            }
            if (!seenDirectories.add(relative)) return
            directories = Math.addExact(directories, 1)
            if (directories > budget.maximumDiscoveryDirectories) {
                throw RepairBudgetExceededException(
                    "generated C discovery exceeds ${budget.maximumDiscoveryDirectories} directories at $relative",
                )
            }
        }
        fun names(directory: LinuxDescriptor, relativeDirectory: String): List<String> {
            val discovered = ArrayList<String>()
            Files.newDirectoryStream(repairDescriptorPath(directory)).use { stream ->
                stream.forEach { path ->
                    val name = path.fileName.toString()
                    require(name.isNotBlank() && '/' !in name && name !in setOf(".", "..")) {
                        "generated C discovery returned an invalid directory entry"
                    }
                    countEntry(normalizedProfilePath("$relativeDirectory/$name"))
                    discovered += name
                }
            }
            discovered.sort()
            return discovered
        }
        fun traverse(
            directory: LinuxDescriptor,
            relativeDirectory: String,
            depth: Int,
            excludedAncestor: Boolean,
            rootMount: Long,
        ) {
            names(directory, relativeDirectory).forEach { name ->
                val relative = normalizedProfilePath("$relativeDirectory/$name")
                val entry = requireNotNull(LinuxFilesystemSyscalls.openPathAtOrNull(directory.fd, name)) {
                    "generated C discovery entry disappeared: $relative"
                }
                entry.use {
                    require(!entry.identity.isSymbolicLink && entry.identity.mountId == rootMount) {
                        "generated C discovery rejects links or mounted entries: $relative"
                    }
                    when {
                        entry.identity.isDirectory -> {
                            countDirectory(relative, depth + 1)
                            LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, name).use { child ->
                                require(child.identity.key == entry.identity.key && child.identity.mountId == rootMount) {
                                    "generated C discovery directory changed identity: $relative"
                                }
                                traverse(
                                    child,
                                    relative,
                                    depth + 1,
                                    excludedAncestor || relative.endsWith(".repair"),
                                    rootMount,
                                )
                            }
                        }
                        entry.identity.isRegularFile -> {
                            if (!excludedAncestor && !relative.endsWith(".repair")) {
                                if (relative !in paths && paths.size >= budget.maximumSourceFiles) {
                                    throw RepairBudgetExceededException(
                                        "generated C project has more than ${budget.maximumSourceFiles} source files",
                                    )
                                }
                                paths += relative
                            }
                        }
                        else -> error("generated C project contains a non-regular source input: $relative")
                    }
                }
            }
        }

        fun discoverDeclaredPath(
            directory: LinuxDescriptor,
            components: List<String>,
            component: Int,
            rootMount: Long,
            sourceRoot: Boolean,
        ) {
            val name = components[component]
            val relative = components.take(component + 1).joinToString("/")
            val entry = LinuxFilesystemSyscalls.openPathAtOrNull(directory.fd, name) ?: return
            entry.use {
                countEntry(relative)
                require(!entry.identity.isSymbolicLink && entry.identity.mountId == rootMount) {
                    "generated C declared input rejects links or mounted entries: $relative"
                }
                if (component == components.lastIndex && !sourceRoot) {
                    require(entry.identity.isRegularFile) { "generated C declared input is not a regular file: $relative" }
                    paths += relative
                } else {
                    require(entry.identity.isDirectory) { "generated C declared input parent is not a directory: $relative" }
                    countDirectory(relative, component + 1)
                    LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, name).use { child ->
                        require(child.identity.key == entry.identity.key && child.identity.mountId == rootMount) {
                            "generated C declared input directory changed identity: $relative"
                        }
                        if (component == components.lastIndex) {
                            traverse(child, relative, component + 1, false, rootMount)
                        } else {
                            discoverDeclaredPath(child, components, component + 1, rootMount, sourceRoot)
                        }
                    }
                }
            }
        }

        openRepairRootDirectory(root).use { rootDescriptor ->
            val rootMount = rootDescriptor.identity.mountId
            val exactFiles = (sourcePolicy.rootFiles + buildDefinition).distinct().sorted()
            exactFiles.forEach { relative ->
                val components = relative.split('/')
                require(components.size <= budget.maximumDiscoveryDepth) {
                    "generated C build definition exceeds discovery depth ${budget.maximumDiscoveryDepth}"
                }
                discoverDeclaredPath(rootDescriptor, components, 0, rootMount, false)
            }
            sourcePolicy.sourceRoots.forEach { relative ->
                val components = relative.split('/')
                require(components.size <= budget.maximumDiscoveryDepth) {
                    "generated C source root exceeds discovery depth ${budget.maximumDiscoveryDepth}"
                }
                discoverDeclaredPath(rootDescriptor, components, 0, rootMount, true)
            }
        }
        if (paths.size > budget.maximumSourceFiles) {
            throw RepairBudgetExceededException(
                "generated C project has more than ${budget.maximumSourceFiles} source files",
            )
        }
        return paths.toList()
    }

    private fun deriveIncludes(
        root: Path,
        sourcePaths: Set<String>,
        budget: RepairResourceBudget,
        readSource: ((String) -> ByteArray)? = null,
    ): Map<String, List<String>> {
        val result = TreeMap<String, List<String>>()
        var count = 0L
        sourcePaths.filter { it.endsWith(".c") || it.endsWith(".h") }.sorted().forEach { relative ->
            val bytes = readSource?.invoke(relative)
                ?: readStableRegularFile(root, relative, budget.maximumSourceFileBytes).bytes
            require(bytes.size.toLong() <= budget.maximumSourceFileBytes)
            validateSourceContent(relative, bytes)
            val text = decodeGeneratedCText(bytes, relative)
            val dependencies = INCLUDE_DIRECTIVE.findAll(text).mapNotNull { match ->
                resolveInclude(relative, match.groupValues[2], match.groupValues[1] == "\"", sourcePaths)
            }.distinct().sorted().toList()
            count = Math.addExact(count, dependencies.size.toLong())
            if (count > budget.maximumDependencyEdges) {
                throw RepairBudgetExceededException(
                    "generated C include evidence exceeds ${budget.maximumDependencyEdges} edges",
                )
            }
            result[relative] = dependencies
        }
        return result
    }

    private fun resolveInclude(
        includingPath: String,
        includeName: String,
        quoted: Boolean,
        sourcePaths: Set<String>,
    ): String? {
        if (includeName.isBlank() || '\\' in includeName || includeName.startsWith('/')) return null
        val candidates = buildList {
            if (quoted) {
                val parent = Path.of(includingPath).parent ?: Path.of("")
                add(parent.resolve(includeName).normalize().pathString.replace('\\', '/'))
            }
            sourcePolicy.interfaceRoots.forEach { add("$it/$includeName") }
            add(includeName)
        }
        return candidates.firstOrNull { candidate ->
            candidate.isNotBlank() && !candidate.startsWith('/') &&
                candidate.split('/').none { it in setOf("", ".", "..") } && candidate in sourcePaths
        }
    }

    private fun normalizedProfilePath(value: String): String {
        require(value.isNotBlank() && '\\' !in value && !value.startsWith('/')) { "invalid generated C profile path" }
        require(value.split('/').none { it in setOf("", ".", "..") }) { "invalid generated C profile path" }
        return value
    }

    private val LEGACY_PLAN_SCHEMA_VERSION = 1
    private val PLAN_SCHEMA_VERSION = 2
    private val BUILD_CONTRACT_SCHEMA_VERSION = 3
    private val MAXIMUM_EVIDENCE_IDENTIFIER_CHARACTERS = 4_096
    private val MAXIMUM_EVIDENCE_TEXT_CHARACTERS = 16 * 1024 * 1024
    private val MAKEFILE = "Makefile"
    private val TYPES_HEADER = "include/decomp_types.h"
    private val SHARED_BUILD_OWNERS = setOf("link", "project")
    private val PLAN_ROOT_KEYS = setOf("schemaVersion", "modules", "dependencyCycles")
    private val LEGACY_PLAN_MODULE_KEYS = setOf(
        "id",
        "sourcePath",
        "headerPath",
        "functionIds",
        "globalIds",
        "boundaryEvidence",
    )
    private val PLAN_MODULE_KEYS = LEGACY_PLAN_MODULE_KEYS + "typeIds"
    private val MODEL_ROOT_KEYS = setOf("schemaVersion", "inputSha256", "functions", "globals", "types")
    private val MODEL_FUNCTION_KEYS = setOf(
        "id",
        "name",
        "address",
        "prototype",
        "status",
        "calls",
        "referencedGlobals",
        "strings",
        "decompiledC",
    )
    private val MODEL_GLOBAL_KEYS = setOf(
        "id",
        "name",
        "address",
        "type",
        "initializer",
        "status",
    )
    private val MODEL_TYPE_KEYS = setOf("id", "declaration", "sourceAddress", "status")
    private val DIAGNOSTIC_FAILURE = Regex(
        "error:|fatal error:|undefined reference|no rule to make target|\\*\\*\\*|failed",
        RegexOption.IGNORE_CASE,
    )
    private val INCLUDE_DIRECTIVE = Regex("(?m)^[ \\t]*#[ \\t]*include[ \\t]*([<\\\"])([^>\\\"\\r\\n]+)[>\\\"]")
}

private fun decodeGeneratedCText(bytes: ByteArray, relative: String): String = try {
    Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(bytes))
        .toString()
} catch (failure: java.nio.charset.CharacterCodingException) {
    throw IllegalArgumentException("generated C profile input is not valid UTF-8 text: $relative", failure)
}

/**
 * Capability required by the generated-C adapter to validate hostile candidate source.
 *
 * A production implementation must snapshot the exact bounded project inputs into a private,
 * quota-backed workspace; clear the host environment; mount only pinned tool/runtime inputs; deny
 * network access; enforce tree-wide pids, memory, CPU/wall, writable-file, and output limits; and
 * return only bounded authenticated build evidence and artifacts. It must never execute a
 * candidate-controlled build file in the canonical project tree. Behavior runs use a fresh
 * contained scope and mount the authenticated executable itself, never its sibling directory.
 */
interface GeneratedCRepairValidationBoundary {
    val assurance: RepairValidationAssurance
    fun requireAvailable()
    fun validateCandidate(request: RepairCandidateValidationRequest): RepairCandidateValidationOutcome =
        throw SandboxUnavailableException("generated-C boundary does not implement immutable candidate validation")
    fun compile(projectDir: Path, logPath: Path, budget: RepairResourceBudget): CompileFailure?
    fun rebuiltProgram(projectDir: Path, budget: RepairResourceBudget): Path
    fun evaluateBehavior(
        id: String,
        projectDir: Path,
        originalBinary: Path,
        rebuiltBinary: Path,
        inputs: List<ProcessInput>,
        reportsDir: Path,
        budget: RepairResourceBudget,
    ): BehaviorComparisonReport
}

/** Fail-closed placeholder until a verified generic process boundary is wired by the application. */
object UnavailableGeneratedCRepairValidationBoundary : GeneratedCRepairValidationBoundary {
    override val assurance: RepairValidationAssurance = RepairValidationAssurance.TEST_ONLY_HOST_PROCESS
    private fun unavailable(): Nothing = throw SandboxUnavailableException(
        "generated-C repair requires a production snapshot/build/behavior validation boundary",
    )

    override fun requireAvailable() = unavailable()
    override fun compile(projectDir: Path, logPath: Path, budget: RepairResourceBudget): CompileFailure? = unavailable()
    override fun rebuiltProgram(projectDir: Path, budget: RepairResourceBudget): Path = unavailable()
    override fun evaluateBehavior(
        id: String,
        projectDir: Path,
        originalBinary: Path,
        rebuiltBinary: Path,
        inputs: List<ProcessInput>,
        reportsDir: Path,
        budget: RepairResourceBudget,
    ): BehaviorComparisonReport = unavailable()
}

/** Generated C/Make profile adapter; all execution is delegated to its mandatory boundary. */
class GeneratedCRepairValidationStrategy(
    private val boundary: GeneratedCRepairValidationBoundary,
) : RepairValidationStrategy {
    override val assurance: RepairValidationAssurance = boundary.assurance
    override fun requireAvailable() = boundary.requireAvailable()

    override fun validateCandidate(request: RepairCandidateValidationRequest): RepairCandidateValidationOutcome =
        if (assurance == RepairValidationAssurance.STRICT_CONTAINED) boundary.validateCandidate(request)
        else super.validateCandidate(request)

    override fun compile(projectDir: Path, logPath: Path, budget: RepairResourceBudget): CompileFailure? =
        boundary.compile(projectDir, logPath, budget)

    override fun rebuiltProgram(projectDir: Path, budget: RepairResourceBudget): Path =
        boundary.rebuiltProgram(projectDir, budget)

    override fun evaluateBehavior(
        id: String,
        projectDir: Path,
        originalBinary: Path,
        rebuiltBinary: Path,
        inputs: List<ProcessInput>,
        reportsDir: Path,
        budget: RepairResourceBudget,
    ): BehaviorComparisonReport = boundary.evaluateBehavior(
        id,
        projectDir,
        originalBinary,
        rebuiltBinary,
        inputs,
        reportsDir,
        budget,
    )
}
