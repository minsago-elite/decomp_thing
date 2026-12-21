package decompengine.oracle.structural

import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.project.NativeCallAddressV1
import decompengine.project.NativeCallBindingsV1
import decompengine.project.ProgramModelJson
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import kotlinx.serialization.json.*

internal object SameLinkSourceFixture {
    const val BASE = 0UL
    const val A = 0x80
    const val B = 0x160
    const val C = 0x180
    val ranges = listOf(0x80UL to 0x200UL)
    val policy = "47b9f6f1838dc0c42a9400d12ca63f8b979cb6c066b05fdb8d0b66fde497fddf"

    fun sha(data: ByteArray) = OracleArtifacts.sha256(data)
    fun str(text: String) = JsonPrimitive(text)
    fun obj(vararg fields: Pair<String, JsonElement>) = JsonObject(mapOf(*fields))
    fun arr(vararg values: JsonElement) = JsonArray(values.toList())
    fun row(bytes: ByteArray) = OracleJson.parse(bytes).jsonObject
    fun JsonObject.text(field: String) = getValue(field).jsonPrimitive.content
    fun JsonObject.rows(field: String) = getValue(field).jsonArray.map { it.jsonObject }
    fun compact(value: JsonElement): ByteArray = (compactText(value) + "\n").encodeToByteArray()
    private fun compactText(value: JsonElement): String = when (value) {
        is JsonObject -> value.entries.sortedBy { it.key }.joinToString(prefix = "{", postfix = "}", separator = ",") {
            JsonPrimitive(it.key).toString() + ":" + compactText(it.value)
        }
        is JsonArray -> value.joinToString(prefix = "[", postfix = "]", separator = ",") { compactText(it) }
        else -> value.toString()
    }

    fun hex(value: Int) = "0x" + value.toString(16)
    fun fn(value: Int) = "fn_" + value.toString(16).padStart(16, '0')
    fun coordinate(value: Int?, space: String = "image") =
        value?.let { obj("space" to str(space), "offset" to str(hex(it))) } ?: JsonNull

    fun locator(name: String): String {
        val (unit, offset) = when (name) {
            "oa" -> "0x0" to "0x10"
            "ob" -> "0x80" to "0x90"
            "oc" -> "0x80" to "0xa0"
            else -> error("unknown fixture function")
        }
        return """["dwarf",1,"$unit","$offset",46]"""
    }

    fun selectedId(oracle: StructuralFunctionOracleV1, boundary: StructuralSelectedBoundaryProjectionV1,
                   locator: String, start: Int, kind: String = "dwarf-subprogram"): String? {
        val candidates = oracle.document.rows("functions").flatMap { function ->
            function.rows("aliases").flatMap { alias ->
                alias.rows("evidence").filter {
                    it.text("kind") == kind && it.text("locator") == locator
                }.map { function.text("id") }
            }
        }
        require(candidates.size <= 1) { "selected-binding-mismatch" }
        val id = candidates.singleOrNull() ?: return null
        val selected = boundary.oracleFunctions[id]
        val excluded = boundary.excludedFunctions[id]
        require((selected?.rva ?: excluded?.rva) == start.toULong()) { "selected-binding-mismatch" }
        return id
    }

    fun symbolLocator(index: Int) = """["elf-symbol","a/fixture/rich",5,$index]"""

    fun oracleBytes(rich: ByteArray, stripped: ByteArray, exclude: Boolean, excludeTarget: Boolean = false): ByteArray {
        fun artifact(bytes: ByteArray) = obj(
            "inputSha256" to str(sha(bytes)), "elfType" to str("ET_EXEC"), "elfImageBase" to str("0x0"),
            "executableRvaRanges" to arr(obj("start" to str("0x80"), "endExclusive" to str("0x200"))))
        val functions = listOf("oa" to A, "ob" to B, "oc" to C).mapIndexed { index, (id, start) ->
            obj("id" to str(id), "rva" to str(hex(start)), "aliases" to arr(obj(
                "name" to str(id), "availability" to obj("rich" to str("surviving"), "stripped" to str("removed")),
                "evidence" to arr(obj("kind" to str("dwarf-subprogram"), "locator" to str(locator(id))),
                    obj("kind" to str("elf-symbol"), "locator" to str(symbolLocator(index + 1)))),
            )), "exclusion" to if ((id == "oa" && exclude) || (id == "ob" && excludeTarget)) obj(
                "kind" to str("compiler-generated"), "reason" to str("authored selected exclusion")
            ) else JsonNull)
        }
        return OracleJson.canonicalBytes(obj(
            "schemaVersion" to JsonPrimitive(1), "scope" to str("fixture"),
            "oracle" to obj("id" to str("same-link-adjacent"), "source" to str("dwarf-and-symbols"),
                "artifactManifestSha256" to JsonNull),
            "artifacts" to obj("rich" to artifact(rich), "stripped" to artifact(stripped)),
            "scoringPolicy" to obj("nearMissBytes" to JsonPrimitive(4)), "functions" to JsonArray(functions)))
    }

    fun modelBytes(stripped: ByteArray): ByteArray {
        val functions = listOf(A, B, C).map {
            obj("id" to str(fn(it)), "name" to str("fixture_" + it), "address" to str(hex(it)),
                "prototype" to str("void fixture(void)"), "status" to str("recovered"), "calls" to arr(),
                "referencedGlobals" to arr(), "strings" to arr(), "decompiledC" to JsonNull)
        }
        val model = obj("schemaVersion" to JsonPrimitive(1), "inputSha256" to str(sha(stripped)),
                        "functions" to JsonArray(functions), "globals" to arr(), "types" to arr())
        return ProgramModelJson.read(model.toString()).toJson().encodeToByteArray()
    }

    private fun address(value: Int) = obj("kind" to str("address"), "spaceIndex" to JsonPrimitive(1),
        "offsetBits" to str(value.toString(16).padStart(16, '0')))

    fun recovery(stripped: ByteArray, model: ByteArray, sites: List<Pair<Int, Int>>,
                 owner: Int? = A): Recovery {
        val bindings = NativeCallBindingsV1(sha("collector".encodeToByteArray()), "gcc", sha("archive".encodeToByteArray()),
            NativeCallAddressV1(1, "0".repeat(16)), sha(stripped), "x86:LE:64:default",
            model.size.toLong(), sha("exporter".encodeToByteArray()), sha(model))
        val entries = listOf(A, B, C)
        val functions = entries.map {
            obj("recordKind" to str("function"), "entry" to address(it), "bodyAddressCount" to JsonPrimitive(32),
                "bodyRangeCount" to JsonPrimitive(1), "isThunk" to JsonPrimitive(false), "immediateThunkTarget" to JsonNull)
        }
        val flow = obj("code" to JsonPrimitive(3), "name" to str("UNCONDITIONAL_CALL"))
        val callRows = sites.map { (pc, target) ->
            // The selected fixture's executable load maps file 0x180 to VA 0x80.
            val start = pc + 0x100
            val length = if (stripped[start] == 0xe8.toByte()) 5 else 2
            obj("recordKind" to str("site"), "address" to address(pc), "owner" to (owner?.let(::address) ?: JsonNull),
                "observationKind" to str("prototype-call"), "listedLength" to JsonPrimitive(length),
                "delaySlotDepth" to JsonPrimitive(0), "lengthOverridden" to JsonPrimitive(false),
                "byteStatus" to str("available"), "instructionBytes" to str(stripped.copyOfRange(start, start + length)
                    .joinToString("") { it.toUByte().toString(16).padStart(2, '0') }),
                "prototypeFlow" to flow, "effectiveFlow" to flow, "flowOverride" to str("NONE"),
                "prototypeFallThrough" to JsonNull, "effectiveFallThrough" to JsonNull,
                "prototypeTargets" to arr(obj("address" to address(target), "functionEntry" to address(target),
                    "external" to JsonNull, "memoryBlock" to JsonNull)), "references" to arr(), "referenceNeighborhoods" to arr())
        }
        val summaries = entries.map {
            obj("recordKind" to str("function-summary"), "entry" to address(it), "instructionsVisited" to JsonPrimitive(8),
                "prototypeCalls" to JsonPrimitive(if (it == owner) sites.size else 0),
                "analysisCallCandidates" to JsonPrimitive(0), "directTailCandidates" to JsonPrimitive(0),
                "ordinaryJumpInstructions" to JsonPrimitive(0), "unresolvedComputedJumps" to JsonPrimitive(0))
        }
        val unowned = if (owner == null) sites.size else 0
        val zero = listOf("thunks", "analysisCallCandidates", "directTailCandidates",
            "ordinaryJumpInstructions", "unresolvedComputedJumps", "directReferences", "neighborhoodReferences",
            "unownedAnalysisCallCandidates", "unownedDirectTailCandidates")
        val summary = JsonObject(zero.associateWith { JsonPrimitive(0) } + mapOf(
            "coverage" to str("all-currently-listed-instructions-and-recovered-functions"), "functions" to JsonPrimitive(3),
            "instructionsVisited" to JsonPrimitive(24 + unowned), "ownedInstructions" to JsonPrimitive(24),
            "unownedInstructions" to JsonPrimitive(unowned), "unownedPrototypeCalls" to JsonPrimitive(unowned),
            "sites" to JsonPrimitive(sites.size), "prototypeCalls" to JsonPrimitive(sites.size)))
        val bound = obj("collectorSha256" to str(bindings.collectorSha256), "compilerSpecId" to str(bindings.compilerSpecId),
            "ghidraArchiveSha256" to str(bindings.ghidraArchiveSha256), "imageBase" to address(0),
            "inputSha256" to str(bindings.inputSha256), "languageId" to str(bindings.languageId),
            "programModelBytes" to JsonPrimitive(bindings.programModelBytes),
            "programModelExporterSha256" to str(bindings.programModelExporterSha256),
            "programModelSha256" to str(bindings.programModelSha256))
        val spaces = listOf("EXTERNAL" to 10, "ram" to 1).mapIndexed { index, (name, kind) ->
            obj("index" to JsonPrimitive(index), "name" to str(name), "type" to JsonPrimitive(kind),
                "sizeBits" to JsonPrimitive(64), "addressableUnitSize" to JsonPrimitive(1),
                "overlay" to JsonPrimitive(false), "signedOffsets" to JsonPrimitive(false))
        }
        val observations = OracleJson.canonicalBytes(obj(
            "addressSpaces" to JsonArray(spaces), "bindings" to bound, "policy" to str("ghidra-native-call-observations-v1"),
            "records" to JsonArray(functions + callRows + summaries), "schemaVersion" to JsonPrimitive(1), "summary" to summary))
        val manifest = OracleJson.canonicalBytes(obj("bytes" to JsonPrimitive(observations.size),
            "collectorSha256" to str(bindings.collectorSha256), "file" to str("native-calls.json"),
            "inputSha256" to str(bindings.inputSha256), "kind" to str("ghidra-native-call-observation-manifest-v1"),
            "programModelSha256" to str(bindings.programModelSha256), "schemaVersion" to JsonPrimitive(1),
            "sha256" to str(sha(observations))))
        return Recovery(stripped, model, manifest, observations, bindings)
    }

    data class Recovery(val stripped: ByteArray, val model: ByteArray, val manifest: ByteArray,
                        val observations: ByteArray, val bindings: NativeCallBindingsV1) {
        fun freeze() = NativeRecoveredCallPopulationV1.freeze(manifest, observations, model, bindings)

        fun document(subject: JsonArray) = obj(
            "schemaVersion" to JsonPrimitive(1), "provider" to str("call-pair-same-link-fixture-recovery-v1"),
            "subject" to subject,
            "stripped" to sameLinkFileBinding("fixture/stripped", stripped),
            "model" to sameLinkFileBinding("recovery/model.json", model),
            "manifest" to sameLinkFileBinding("recovery/native-manifest.json", manifest),
            "observations" to sameLinkFileBinding("recovery/native-calls.json", observations),
            "nativeBindings" to obj(
                "collectorSha256" to str(bindings.collectorSha256),
                "compilerSpecId" to str(bindings.compilerSpecId),
                "ghidraArchiveSha256" to str(bindings.ghidraArchiveSha256),
                "imageBase" to obj("spaceIndex" to JsonPrimitive(bindings.imageBase.spaceIndex),
                    "offsetBits" to JsonPrimitive(bindings.imageBase.offsetBits)),
                "inputSha256" to str(bindings.inputSha256), "languageId" to str(bindings.languageId),
                "programModelBytes" to JsonPrimitive(bindings.programModelBytes),
                "programModelExporterSha256" to str(bindings.programModelExporterSha256),
                "programModelSha256" to str(bindings.programModelSha256),
            ),
        )
    }

    data class Event(val ordinal: Int, val time: Instant, val actor: String, val action: String,
                     val subject: String, val scope: String, val material: List<String>, val evidence: String)

    // This is authored chronology evidence for the fixture gate.
    fun events(case: String, source: String, recovery: String, stripped: String): List<Event> {
        val start = Instant.parse("2026-01-01T00:00:00Z")
        fun event(ordinal: Int, actor: String, action: String, scope: String, vararg inputs: String) =
            Event(ordinal, start.plusSeconds(ordinal.toLong()), actor, action, case, scope, inputs.toList(),
                "authored-case-history")
        return listOf(
            event(1, "source-author", "read", "source", source),
            event(2, "source-author", "seal", "source", source),
            event(3, "recovery-author", "read", "stripped", stripped),
            event(4, "recovery-author", "seal", "recovery", recovery),
            event(5, "fixture-authorizer", "authorize", "combined", source, recovery),
            event(6, "fixture-joiner", "read", "combined", source, recovery),
        )
    }

    fun authorize(history: List<Event>, case: String, source: String, recovery: String, stripped: String) {
        require(history == events(case, source, recovery, stripped)) { "unauthorized-access" }
    }

    fun <T> withOracle(bytes: ByteArray, block: (StructuralFunctionOracleV1) -> T): T {
        val root = Files.createDirectories(Path.of("build/tmp/same-link-fixtures"))
        val path = Files.createTempFile(root, "function-oracle-", ".json",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        try {
            Files.write(path, bytes)
            return block(StructuralRecoveryV1Inputs.loadFunctionOracle(path))
        } finally {
            Files.delete(path)
        }
    }
}
