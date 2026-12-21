package decompengine.oracle.structural

import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.project.NativeCallAddressV1
import decompengine.project.NativeCallBindingsV1
import decompengine.project.ProgramModelJson
import java.nio.ByteBuffer
import java.nio.ByteOrder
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

    fun elf(rich: Boolean, noPair: Boolean): ByteArray {
        val file = ByteBuffer.allocate(if (rich) 0x580 else 0x500).order(ByteOrder.LITTLE_ENDIAN)
        val sectionNames = "\u0000.debug_info\u0000.shstrtab\u0000.text\u0000.strtab\u0000.symtab\u0000"
        file.put(byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 2, 1, 1))
        file.position(16)
        file.putShort(2).putShort(62).putInt(1).putLong(A.toLong()).putLong(64).putLong(0x400).putInt(0)
        file.putShort(64).putShort(56).putShort(2).putShort(64).putShort(if (rich) 6 else 4).putShort(2)
        fun load(flags: Int, offset: Long, address: Long, size: Long) {
            file.putInt(1).putInt(flags).putLong(offset).putLong(address).putLong(address)
                .putLong(size).putLong(size).putLong(1)
        }
        load(4, 0, 0, 0x80)
        load(5, 0x100, A.toLong(), 0x180)
        file.position(0x100)
        file.put(ByteArray(0x180) { 0x90.toByte() })
        file.position(0x180)
        if (noPair) {
            file.position(0x185).put(byteArrayOf(0x0f, 0xff.toByte()))
        } else {
            file.put(byteArrayOf(0xe8.toByte(), 0x5b, 0, 0, 0, 0xe8.toByte(), 0x76, 0, 0, 0, 0xc3.toByte()))
        }
        file.put(0x1e0, 0xc3.toByte())
        file.put(0x200, 0xc3.toByte())
        fun section(index: Int, name: String, kind: Int, flags: Long, va: Long,
                    offset: Long, size: Long, link: Int = 0, info: Int = 0, entry: Long = 0) {
            file.position(0x400 + index * 64)
            file.putInt(sectionNames.indexOf(name)).putInt(kind).putLong(flags).putLong(va)
                .putLong(offset).putLong(size).putInt(link).putInt(info).putLong(1).putLong(entry)
        }
        if (rich) {
            file.position(0x280).put(byteArrayOf(1, 46, 72, 0))
            val symbols = "\u0000oa\u0000ob\u0000oc\u0000"
            file.position(0x340).put(symbols.encodeToByteArray())
            file.position(0x360 + 24)
            for ((index, start) in listOf(A, B, C).withIndex()) {
                file.putInt(1 + index * 3).put(0x12).put(0).putShort(3).putLong(start.toLong())
                    .putLong(if (start == A) 0x8b else 1)
            }
            section(1, ".debug_info", 1, 0, 0, 0x280, 4)
            section(4, ".strtab", 3, 0, 0, 0x340, symbols.length.toLong())
            section(5, ".symtab", 2, 0, 0, 0x360, 96, 4, 1, 24)
        }
        file.position(0x300).put(sectionNames.encodeToByteArray())
        section(2, ".shstrtab", 3, 0, 0, 0x300, sectionNames.length.toLong())
        section(3, ".text", 1, 6, 0x80, 0x100, 0x180)
        return file.array()
    }

    fun checkGeometry(bytes: ByteArray) {
        val elf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(elf.getInt(0) == 0x464c457f && elf.getShort(16).toInt() == 2 &&
            elf.getShort(18).toInt() == 62 && elf.getLong(32) == 64L &&
            elf.getShort(54).toInt() == 56 && elf.getShort(56).toInt() == 2)
        require(elf.getInt(64) == 1 && elf.getLong(80) == 0L)
        require(elf.getInt(120) == 1 && elf.getInt(124) == 5 && elf.getLong(128) == 0x100L &&
            elf.getLong(136) == 0x80L && elf.getLong(152) == 0x180L && elf.getLong(160) == 0x180L)
    }

    fun oracleBytes(rich: ByteArray, stripped: ByteArray, exclude: Boolean): ByteArray {
        fun artifact(bytes: ByteArray) = obj(
            "inputSha256" to str(sha(bytes)), "elfType" to str("ET_EXEC"), "elfImageBase" to str("0x0"),
            "executableRvaRanges" to arr(obj("start" to str("0x80"), "endExclusive" to str("0x200"))))
        val functions = listOf("oa" to A, "ob" to B, "oc" to C).mapIndexed { index, (id, start) ->
            obj("id" to str(id), "rva" to str(hex(start)), "aliases" to arr(obj(
                "name" to str(id), "availability" to obj("rich" to str("surviving"), "stripped" to str("removed")),
                "evidence" to arr(obj("kind" to str("dwarf-subprogram"), "locator" to str(locator(id))),
                    obj("kind" to str("elf-symbol"), "locator" to str(symbolLocator(index + 1)))),
            )), "exclusion" to if (id == "oa" && exclude) obj(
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

    fun recovery(stripped: ByteArray, model: ByteArray, sites: List<Pair<Int, Int>>): Recovery {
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
            obj("recordKind" to str("site"), "address" to address(pc), "owner" to address(A),
                "observationKind" to str("prototype-call"), "listedLength" to JsonPrimitive(5),
                "delaySlotDepth" to JsonPrimitive(0), "lengthOverridden" to JsonPrimitive(false),
                "byteStatus" to str("available"), "instructionBytes" to str(stripped.copyOfRange(pc + 0x80, pc + 0x85)
                    .joinToString("") { it.toUByte().toString(16).padStart(2, '0') }),
                "prototypeFlow" to flow, "effectiveFlow" to flow, "flowOverride" to str("NONE"),
                "prototypeFallThrough" to JsonNull, "effectiveFallThrough" to JsonNull,
                "prototypeTargets" to arr(obj("address" to address(target), "functionEntry" to address(target),
                    "external" to JsonNull, "memoryBlock" to JsonNull)), "references" to arr(), "referenceNeighborhoods" to arr())
        }
        val summaries = entries.map {
            obj("recordKind" to str("function-summary"), "entry" to address(it), "instructionsVisited" to JsonPrimitive(8),
                "prototypeCalls" to JsonPrimitive(if (it == A) sites.size else 0),
                "analysisCallCandidates" to JsonPrimitive(0), "directTailCandidates" to JsonPrimitive(0),
                "ordinaryJumpInstructions" to JsonPrimitive(0), "unresolvedComputedJumps" to JsonPrimitive(0))
        }
        val zero = listOf("thunks", "unownedInstructions", "analysisCallCandidates", "directTailCandidates",
            "ordinaryJumpInstructions", "unresolvedComputedJumps", "directReferences", "neighborhoodReferences",
            "unownedPrototypeCalls", "unownedAnalysisCallCandidates", "unownedDirectTailCandidates")
        val summary = JsonObject(zero.associateWith { JsonPrimitive(0) } + mapOf(
            "coverage" to str("all-currently-listed-instructions-and-recovered-functions"), "functions" to JsonPrimitive(3),
            "instructionsVisited" to JsonPrimitive(24), "ownedInstructions" to JsonPrimitive(24),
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
        fun seal(): String {
            NativeRecoveredCallPopulationV1.freeze(manifest, observations, model, bindings)
            return sha(compact(arr(*listOf(stripped, model, manifest, observations).map {
                arr(JsonPrimitive(it.size), str(sha(it)))
            }.toTypedArray())))
        }
    }

    data class Event(val ordinal: Int, val time: Instant, val actor: String, val action: String,
                     val material: String, val witness: String)
    fun events(source: String, recovery: String): List<Event> {
        val start = Instant.parse("2026-01-01T00:00:00Z")
        return listOf(Event(1, start, "source-author", "seal-source", source, "fixture-witness"),
                      Event(2, start.plusSeconds(1), "recovery-author", "seal-recovery", recovery, "fixture-witness"),
                      Event(3, start.plusSeconds(2), "fixture-joiner", "read-both", source + recovery, "fixture-witness"))
    }

    fun authorize(history: List<Event>, source: String, recovery: String) {
        require(history == events(source, recovery)) { "unauthorized-access" }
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
