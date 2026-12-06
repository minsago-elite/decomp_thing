package decompengine.web

import decompengine.project.GeneratedFileEvidence
import decompengine.project.ProjectContentKind
import decompengine.project.ProjectFileRole
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Facts one structure projection sidecar is bound to. A reader compares each against the current candidate:
 * the attempt identity and source digest, the captured input, manifest and descriptor digests, a still
 * registered profile, and streaming receipts of the model and plan records.
 */
internal class WebStructureProjectionBinding(
    val jobId: String, val runId: String, val revisionId: String, val sourceSha256: String, val inputSha256: String,
    val profileId: String, val profileSha256: String, val manifestSha256: String, val descriptorSha256: String,
    val model: WebStructureRecord, val plan: WebStructureRecord?,
)

/**
 * Validated-manifest facts a projected read cannot recompute without parsing the manifest: the profile's
 * confidence-evidence record and declaration, and the counts of manifest-unresolved entity and implementation IDs.
 */
internal class WebStructureManifestFacts(val confidenceFile: GeneratedFileEvidence?, val confidenceDeclared: Boolean,
    val unresolvedEntities: Int, val unresolvedImplementations: Int)

/** One decoded projection: the index for the current reference, its retained-byte charges and manifest facts. */
internal class WebStructureProjectionDecoded(val index: WebProgramStructureIndex, val retention: WebStructureRetention,
    val facts: WebStructureManifestFacts)

internal class WebStructureProjectionRefused(reason: String) : Exception(reason)

/** A projection string has no lossless UTF-8 form; publication is refused and the canonical reader serves it. */
internal class WebStructureProjectionUnencodable : Exception("structure projection text is not lossless UTF-8")

/**
 * Versioned binary form of an available [WebProgramStructureIndex], published beside (not inside) the candidate's
 * exported source tree. Layout, all integers big-endian:
 *
 * magic `DCSTPRJ1`, u32 format version, then six sections, each a u8 tag and a u32 byte length:
 * 1 header (binding, outcomes, record digests, retained charges), 2 string table (u32 count, u32 byte lengths,
 * UTF-8 bytes), 3 identity-ordered source paths, 4 the three entity tables (columns, canonical model offsets and
 * references as string indices, and the default inventory order), 5 modules, 6 manifest facts. Nothing may
 * follow the last section.
 *
 * Decoding checks every count, index, length and allocation estimate before it allocates, and the result never
 * depends on the stored order being right: a table recomputes its address order when a preset is not valid.
 */
internal object WebStructureProjectionCodec {
    const val FORMAT_VERSION = 1
    const val FILE_NAME = decompengine.jobs.RunSidecars.STRUCTURE_PROJECTION
    const val MAXIMUM_BYTES = 64 * 1024 * 1024
    private val MAGIC = "DCSTPRJ1".toByteArray(Charsets.US_ASCII)
    private const val MAXIMUM_STRINGS = 4_000_000
    private const val MAXIMUM_STRING_BYTES = 64 * 1024
    private const val MAXIMUM_HEADER_STRING_BYTES = 4096 * 4
    private const val MAXIMUM_MODULE_LIST = WebProgramStructureBuilder.MAXIMUM_REFERENCES
    private const val NONE = -1

    /** Only an available model with every plan outcome bound to a captured record (or no plan) is published. */
    fun publishable(index: WebProgramStructureIndex): Boolean =
        index.available && index.model != null && index.tables.size == WebStructureKind.entries.size &&
            (index.plan != null || index.planOutcome.state == "not-recorded")

    fun encode(index: WebProgramStructureIndex, binding: WebStructureProjectionBinding, retention: WebStructureRetention,
        facts: WebStructureManifestFacts): ByteArray {
        require(publishable(index) && retention.bytes == index.retainedBytes)
        val strings = LinkedHashMap<String, Int>()
        fun ref(value: String): Int = strings.getOrPut(value) { strings.size }
        fun section(output: DataOutputStream, tag: Int, body: (DataOutputStream) -> Unit) {
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use(body)
            output.writeByte(tag); output.writeInt(bytes.size()); bytes.writeTo(output)
        }
        // Reference every string first so the table precedes the sections that index it.
        val files = index.sourceFileIds.keys.map(::ref)
        val tables = index.tables.map { table ->
            IntArray(table.size) { ref(table.ids[it]) } to IntArray(table.size) { row -> table.names[row]?.let(::ref) ?: NONE }
        }
        val references = index.tables.map { table ->
            table.calls.map { values -> IntArray(values.size) { ref(values[it]) } } to
                table.referencedGlobals.map { values -> IntArray(values.size) { ref(values[it]) } }
        }
        val modules = index.modules.map { module ->
            listOf(listOf(module.id, module.sourcePath, module.headerPath, module.implementationDeclaration),
                module.functionIds, module.globalIds, module.typeIds, module.boundaryEvidence, module.cycle).map { list -> list.map(::ref) }
        }
        val output = ByteArrayOutputStream()
        DataOutputStream(output).use { out ->
            out.write(MAGIC); out.writeInt(FORMAT_VERSION)
            section(out, 1) { header ->
                listOf(binding.jobId, binding.runId, binding.revisionId, binding.sourceSha256, binding.inputSha256, binding.profileId,
                    binding.profileSha256, binding.manifestSha256, binding.descriptorSha256).forEach { header.text(it) }
                header.record(binding.model)
                header.writeBoolean(binding.plan != null); binding.plan?.let { header.record(it) }
                header.text(index.outcome.state); header.optionalText(index.outcome.reason)
                header.writeInt(index.modelSchemaVersion ?: NONE)
                header.text(index.planOutcome.state); header.optionalText(index.planOutcome.reason)
                header.optionalText(index.sharedInterfacePath)
                header.writeInt(index.unknownPlanReferences)
                header.writeLong(index.retainedBytes)
                header.writeInt(WebStructureCharge.entries.size)
                WebStructureCharge.entries.forEach { header.writeLong(retention[it]) }
            }
            section(out, 2) { table ->
                val encoded = strings.keys.map(::strictUtf8)
                table.writeInt(encoded.size)
                encoded.forEach { table.writeInt(it.size) }
                encoded.forEach { table.write(it) }
            }
            section(out, 3) { section -> section.writeInt(files.size); files.forEach(section::writeInt) }
            section(out, 4) { section ->
                for ((kind, table) in index.tables.withIndex()) {
                    val (ids, names) = tables[kind]
                    val (calls, globals) = references[kind]
                    section.writeInt(table.size)
                    ids.forEach(section::writeInt); names.forEach(section::writeInt)
                    table.addresses.forEach(section::writeLong)
                    table.hasAddress.forEach { section.writeBoolean(it) }
                    table.status.forEach { section.writeByte(it.ordinal) }
                    table.offsets.forEach(section::writeLong)
                    table.owners.forEach(section::writeInt)
                    for (row in 0 until table.size) {
                        section.writeByte((if (table.implementationUnresolved[row]) 1 else 0) or (if (table.recoveryUnresolved[row]) 2 else 0))
                    }
                    for (lists in listOf(calls, globals)) {
                        lists.forEach { section.writeInt(it.size) }
                        lists.forEach { values -> values.forEach(section::writeInt) }
                    }
                    table.stringCounts.forEach(section::writeInt)
                    // The default inventory order (unsigned address, then identity), as the page reader uses it.
                    val order = table.byAddress
                    section.writeInt(order.size); order.forEach(section::writeInt)
                }
            }
            section(out, 5) { section ->
                section.writeInt(modules.size)
                for (lists in modules) {
                    lists[0].forEach(section::writeInt)
                    for (list in lists.drop(1)) { section.writeInt(list.size); list.forEach(section::writeInt) }
                }
            }
            section(out, 6) { section ->
                val file = facts.confidenceFile
                section.writeBoolean(file != null)
                if (file != null) {
                    section.text(file.path); section.text(file.sha256); section.text(file.generator); section.optionalText(file.promptSha256)
                    section.writeInt(file.entityIds.size); file.entityIds.forEach { section.text(it) }
                    section.writeByte(when (file.acceptedImplementation) { null -> NONE; false -> 0; true -> 1 })
                    section.writeInt(file.roles.size); file.roles.forEach { section.text(it.wireName) }
                    section.text(file.contentKind.wireName)
                }
                section.writeBoolean(facts.confidenceDeclared)
                section.writeInt(facts.unresolvedEntities); section.writeInt(facts.unresolvedImplementations)
            }
        }
        return output.toByteArray().also { require(it.size <= MAXIMUM_BYTES) { "structure projection exceeds its byte ceiling" } }
    }

    /** The bound facts only; cheap enough to compare against current evidence before any column is decoded. */
    fun binding(bytes: ByteArray): WebStructureProjectionBinding = refuse {
        val input = Input(bytes)
        input.preamble()
        input.section(1).let { header -> header.binding().also { header.skipRest() } }
    }

    fun decode(bytes: ByteArray, reference: WebRevisionSourceReference, metadataVersion: String): WebStructureProjectionDecoded = refuse {
        val input = Input(bytes)
        input.preamble()
        val header = input.section(1)
        val binding = header.binding()
        if (binding.jobId != reference.jobId || binding.runId != reference.runId || binding.revisionId != reference.revisionId ||
            binding.sourceSha256 != reference.sourceSha256) refused("binding")
        val outcome = WebStructureOutcome(header.text(), header.optionalText())
        val schema = header.int().takeIf { it != NONE }
        val planOutcome = WebStructureOutcome(header.text(), header.optionalText())
        val shared = header.optionalText()
        val unknown = header.int().also { if (it < 0) refused("unknown references") }
        val retainedBytes = header.long()
        if (header.int() != WebStructureCharge.entries.size) refused("charges")
        var chargedTotal = 0L
        val charges = LongArray(WebStructureCharge.entries.size) {
            header.long().also { value ->
                // Bounded aggregate: no stored charge or partial sum may exceed the retained ceiling, so it cannot overflow.
                if (value < 0 || value > WebProgramStructureBuilder.MAXIMUM_RETAINED_BYTES - chargedTotal) refused("charge")
                chargedTotal += value
            }
        }
        if (retainedBytes !in 0..WebProgramStructureBuilder.MAXIMUM_RETAINED_BYTES || chargedTotal != retainedBytes) refused("retained bytes")
        if (outcome.state != "available" || outcome.reason != null) refused("outcome")
        if ((binding.plan == null) != (planOutcome.state == "not-recorded")) refused("plan outcome")
        header.end()

        val budget = DecodeBudget()
        val strings = decodeStrings(input.section(2), budget)
        fun string(index: Int): String = resolveString(strings, index)

        val fileSection = input.section(3)
        val fileCount = fileSection.count(WebSourceCatalogSnapshot.MAXIMUM_FILES, 4)
        budget.charge(16L + 4L * fileCount)
        val paths = List(fileCount) { string(fileSection.int()) }
        // The duplicate check's set and the file-ID map (one node and one 64-hex identity string per path).
        budget.charge(fileCount * (48L + 48L + 64L + 2L * 96L) + 64L)
        if (paths.toSet().size != paths.size) refused("duplicate source path")
        fileSection.end()
        if (shared != null && shared !in paths) refused("shared interface")

        val tableSection = input.section(4)
        val tables = WebStructureKind.entries.map { decodeTable(tableSection, it, strings, budget) }
        tableSection.end()

        val moduleSection = input.section(5)
        // The smallest module is four string indices and five list counts (an empty module encodes to 36 bytes).
        val moduleCount = moduleSection.count(WebSourceCatalogSnapshot.MAXIMUM_FILES, 4 * 4 + 5 * 4)
        budget.charge(moduleCount * 256L)
        fun list(): List<String> {
            val size = moduleSection.count(MAXIMUM_MODULE_LIST, 4)
            budget.charge(16L + 8L * size)
            return List(size) { string(moduleSection.int()) }
        }
        val modules = List(moduleCount) {
            val id = string(moduleSection.int()); val sourcePath = string(moduleSection.int())
            val headerPath = string(moduleSection.int()); val declaration = string(moduleSection.int())
            if (declaration !in setOf("accepted", "unaccepted", "not-classified")) refused("declaration")
            WebStructureModule(id, sourcePath, headerPath, list(), list(), list(), list(), declaration, list())
        }
        moduleSection.end()
        val factSection = input.section(6)
        val confidence = if (!factSection.boolean()) null else {
            val path = factSection.text(); val sha256 = factSection.text(); val generator = factSection.text()
            val prompt = factSection.optionalText()
            val entityCount = factSection.count(WebProgramStructureBuilder.MAXIMUM_MODEL_REFERENCES, 4)
            budget.charge(16L + 8L * entityCount)
            val entityIds = List(entityCount) { factSection.text { length -> budget.charge(64L + 2L * length) } }
            val accepted = when (factSection.byte()) { NONE -> null; 0 -> false; 1 -> true; else -> refused("acceptance") }
            val roles = List(factSection.count(ProjectFileRole.entries.size, 4)) { factSection.text() }.map { wire ->
                ProjectFileRole.entries.singleOrNull { it.wireName == wire } ?: refused("role")
            }.toSet()
            val contentKind = factSection.text().let { wire -> ProjectContentKind.entries.singleOrNull { it.wireName == wire } ?: refused("content kind") }
            // GeneratedFileEvidence validates by sorting a copy (reference array, merge scratch and the result), then
            // checks uniqueness on equal neighbors without another allocation; charge the copy before constructing it.
            budget.charge(3L * (16L + 8L * entityCount) + 256L)
            GeneratedFileEvidence(path, sha256, generator, prompt, entityIds, accepted, roles, contentKind)
        }
        val facts = WebStructureManifestFacts(confidence, factSection.boolean(),
            factSection.int().also { if (it < 0) refused("unresolved") }, factSection.int().also { if (it < 0) refused("unresolved") })
        factSection.end()
        input.end()
        if (modules.isNotEmpty() && binding.plan == null) refused("modules without plan")
        for (table in tables) for (owner in table.owners) if (owner >= modules.size) refused("owner")

        val index = WebProgramStructureIndex(reference, binding.manifestSha256, binding.descriptorSha256, binding.inputSha256,
            metadataVersion, WebStructureOutcome.AVAILABLE, binding.model, schema, planOutcome, binding.plan, tables, modules,
            revisionSourceFileIds(reference, paths), shared, unknown, retainedBytes,
            // The manifest facts the graph and scorecard join: the profile from the binding, the rest from section 6.
            profileId = binding.profileId, profileSha256 = binding.profileSha256, confidenceFile = facts.confidenceFile,
            confidenceDeclared = facts.confidenceDeclared, manifestUnresolvedEntities = facts.unresolvedEntities,
            manifestUnresolvedImplementations = facts.unresolvedImplementations)
        WebStructureProjectionDecoded(index, WebStructureRetention(charges), facts)
    }

    /** Check allocation estimates before constructing each section's objects and arrays. */
    private class DecodeBudget {
        private var allocated = 0L

        fun charge(bytes: Long) {
            if (bytes < 0 || bytes > WebProgramStructureBuilder.MAXIMUM_RETAINED_BYTES - allocated) refused("allocation")
            allocated += bytes
        }
    }

    private fun decodeStrings(stringSection: Section, budget: DecodeBudget): Array<String> {
        val count = stringSection.count(MAXIMUM_STRINGS, 4)
        budget.charge(16L + 4L * count)
        val lengths = stringSection.ints(count)
        for (length in lengths) if (length !in 0..MAXIMUM_STRING_BYTES) refused("string length")
        var total = 0L
        for (length in lengths) { total += length; budget.charge(64L + 2L * length) }
        if (total != stringSection.remaining().toLong()) refused("string bytes")
        val strings = Array(count) { stringSection.utf8(lengths[it]) }
        stringSection.end()
        return strings
    }

    private fun resolveString(strings: Array<String>, index: Int): String =
        if (index in strings.indices) strings[index] else refused("string index")

    private fun decodeTable(tableSection: Section, kind: WebStructureKind, strings: Array<String>,
        budget: DecodeBudget): WebStructureTable {
        val maximum = if (kind == WebStructureKind.FUNCTION) WebProgramStructureBuilder.MAXIMUM_FUNCTIONS
            else WebProgramStructureBuilder.MAXIMUM_GLOBALS_OR_TYPES
        // Fixed columns: id, name, address, presence, status, offset, owner, flags, two reference counts, string count.
        val rows = tableSection.count(maximum, 4 + 4 + 8 + 1 + 1 + 8 + 4 + 1 + 4 + 4 + 4 + 4)
        budget.charge(rows * 64L + 256L)
        val ids = Array(rows) { resolveString(strings, tableSection.int()) }
        val names = Array(rows) { tableSection.int().let { if (it == NONE) null else resolveString(strings, it) } }
        val addresses = tableSection.longs(rows)
        val hasAddress = BooleanArray(rows) { tableSection.boolean() }
        val statuses = WebExtractionStatus.entries
        val status = Array(rows) { statuses.getOrNull(tableSection.byte()) ?: refused("status") }
        val offsets = tableSection.longs(rows)
        for (offset in offsets) if (offset < 0) refused("offset")
        val owners = tableSection.ints(rows)
        for (owner in owners) if (owner < OWNER_NOT_RECORDED) refused("owner")
        val implementation = BooleanArray(rows)
        val recovery = BooleanArray(rows)
        for (row in 0 until rows) {
            val flags = tableSection.byte()
            if (flags !in 0..3) refused("flags")
            implementation[row] = flags and 1 != 0; recovery[row] = flags and 2 != 0
        }
        var referenceTotal = 0L
        fun references(): Array<Array<String>> {
            val sizes = IntArray(rows) { tableSection.int().also { if (it !in 0..WebProgramStructureBuilder.MAXIMUM_REFERENCES) refused("references") } }
            val sum = sizes.fold(0L) { acc, value -> acc + value }
            referenceTotal += sum
            if (referenceTotal > WebProgramStructureBuilder.MAXIMUM_MODEL_REFERENCES || sum * 4 > tableSection.remaining()) refused("references")
            budget.charge(sum * 8 + rows * 24L)
            return Array(rows) { row -> if (sizes[row] == 0) NO_IDENTIFIERS else Array(sizes[row]) { resolveString(strings, tableSection.int()) } }
        }
        val calls = references()
        val globals = references()
        val stringCounts = IntArray(rows) { tableSection.int().also { if (it < 0) refused("string count") } }
        val orderSize = tableSection.count(rows, 4)
        if (orderSize != 0 && orderSize != rows) refused("order")
        budget.charge(16L + 4L * orderSize)
        val order = IntArray(orderSize) { tableSection.int().also { if (it !in 0 until rows) refused("order index") } }
        // Reserve the identity map even when sorted IDs allow construction to wait for a lookup.
        budget.charge(16L + rows * 48L + 4L * Integer.highestOneBit(maxOf(1, rows * 2)) * 2)
        return WebStructureTable(kind, ids, names, addresses, hasAddress, status, offsets, owners, implementation, recovery, calls, globals,
            stringCounts, presetAddressOrder = order.takeIf { orderSize == rows }, deferSortedIdIndex = true)
    }

    private val NO_IDENTIFIERS = emptyArray<String>()

    private fun refused(reason: String): Nothing = throw WebStructureProjectionRefused(reason)

    /** Buffer underflow, index and argument failures of a malformed sidecar are refusals too. */
    private inline fun <T> refuse(action: () -> T): T = try { action() } catch (failure: RuntimeException) {
        throw WebStructureProjectionRefused("malformed: ${failure.javaClass.simpleName}")
    }

    private fun DataOutputStream.text(value: String) {
        val bytes = strictUtf8(value)
        writeInt(bytes.size); write(bytes)
    }

    /**
     * The exact UTF-8 bytes of [value], or a refusal. The canonical model reader admits escaped unpaired
     * surrogates; a lossy encoding would turn `fn_\uD800` into `fn_?` and merge identities that the canonical
     * reader keeps distinct, so such a revision is not published and stays on the canonical reader.
     */
    private fun strictUtf8(value: String): ByteArray {
        val encoder = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        val buffer = try { encoder.encode(java.nio.CharBuffer.wrap(value)) }
            catch (_: CharacterCodingException) { throw WebStructureProjectionUnencodable() }
        return ByteArray(buffer.remaining()).also { buffer.get(it) }
    }
    private fun DataOutputStream.optionalText(value: String?) { if (value == null) writeInt(NONE) else text(value) }
    private fun DataOutputStream.record(record: WebStructureRecord) { text(record.path); text(record.sha256); writeLong(record.sizeBytes) }

    private class Input(private val bytes: ByteArray) {
        private val buffer = ByteBuffer.wrap(bytes)
        fun preamble() {
            if (bytes.size > MAXIMUM_BYTES || bytes.size < MAGIC.size + 4) refused("size")
            for (index in MAGIC.indices) if (buffer.get() != MAGIC[index]) refused("magic")
            if (buffer.getInt() != FORMAT_VERSION) refused("format")
        }
        fun section(tag: Int): Section {
            if (buffer.get().toInt() != tag) refused("section order")
            val length = buffer.getInt()
            if (length < 0 || length > buffer.remaining()) refused("section length")
            val start = buffer.position()
            buffer.position(start + length)
            return Section(ByteBuffer.wrap(bytes, start, length).slice())
        }
        fun end() { if (buffer.hasRemaining()) refused("trailing bytes") }
    }

    private class Section(private val buffer: ByteBuffer) {
        private val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        fun int(): Int = buffer.getInt()
        fun long(): Long = buffer.getLong()
        // Only used for fixed columns whose entire range was checked by count().
        fun ints(size: Int): IntArray {
            val values = IntArray(size)
            buffer.asIntBuffer().get(values)
            buffer.position(buffer.position() + size * Int.SIZE_BYTES)
            return values
        }
        fun longs(size: Int): LongArray {
            val values = LongArray(size)
            buffer.asLongBuffer().get(values)
            buffer.position(buffer.position() + size * Long.SIZE_BYTES)
            return values
        }
        fun byte(): Int = buffer.get().toInt()
        fun boolean(): Boolean = when (buffer.get().toInt()) { 0 -> false; 1 -> true; else -> refused("boolean") }
        fun remaining(): Int = buffer.remaining()
        /** A count no larger than [maximum] whose elements of at least [elementBytes] each still fit. */
        fun count(maximum: Int, elementBytes: Int): Int {
            val value = buffer.getInt()
            if (value < 0 || value > maximum || value.toLong() * elementBytes > buffer.remaining()) refused("count")
            return value
        }
        fun utf8(length: Int): String {
            if (length > buffer.remaining()) refused("string bytes")
            val start = buffer.position()
            val bytes = buffer.array()
            val offset = buffer.arrayOffset() + start
            var index = offset
            val end = offset + length
            while (index < end && bytes[index] >= 0) index++
            val value = if (index == end) String(bytes, offset, length, Charsets.ISO_8859_1)
                else try { decoder.decode(buffer.duplicate().position(start).limit(start + length) as ByteBuffer).toString() }
                    catch (_: CharacterCodingException) { refused("utf-8") }
            buffer.position(start + length)
            return value
        }
        /** One inline string; [charge] sees its byte length before the string is allocated. */
        fun text(charge: (Int) -> Unit = {}): String {
            val length = buffer.getInt()
            if (length !in 0..MAXIMUM_HEADER_STRING_BYTES) refused("text")
            charge(length)
            return utf8(length)
        }
        fun optionalText(): String? {
            val length = buffer.getInt()
            if (length == NONE) return null
            if (length !in 0..MAXIMUM_HEADER_STRING_BYTES) refused("text")
            return utf8(length)
        }
        fun record(): WebStructureRecord {
            val path = text(); val sha256 = text(); val size = long()
            if (!sha256.matches(SHA256) || size < 0) refused("record")
            return WebStructureRecord(path, sha256, size)
        }
        fun binding(): WebStructureProjectionBinding {
            val values = List(9) { text() }
            for (digest in listOf(values[3], values[4], values[6], values[7], values[8])) if (!digest.matches(SHA256)) refused("digest")
            val model = record()
            val plan = if (boolean()) record() else null
            return WebStructureProjectionBinding(values[0], values[1], values[2], values[3], values[4], values[5], values[6],
                values[7], values[8], model, plan)
        }
        fun skipRest() { buffer.position(buffer.limit()) }
        fun end() { if (buffer.hasRemaining()) refused("section trailing bytes") }
    }

    private val SHA256 = Regex("[a-f0-9]{64}")
}
