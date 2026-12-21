package decompengine.oracle.structural

import decompengine.oracle.structural.SameLinkSourceFixture.arr
import decompengine.oracle.structural.SameLinkSourceFixture.compact
import decompengine.oracle.structural.SameLinkSourceFixture.obj
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.sha
import decompengine.oracle.structural.SameLinkSourceFixture.str
import decompengine.oracle.structural.SameLinkSourceFixture.text
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*

internal fun sameLinkFileBinding(path: String, data: ByteArray) =
    obj("path" to str(path), "bytes" to JsonPrimitive(data.size), "sha256" to str(sha(data)))

internal fun sameLinkResource(name: String): JsonObject {
    require(name.matches(Regex("[a-z0-9./-]+")) && name.split('/').none { it in listOf("", ".", "..") })
    val path = "/oracle/structural/same-link-source/$name"
    return checkNotNull(SameLinkSourceBinding::class.java.getResourceAsStream(path)).use {
        val bytes = it.readNBytes(256 * 1024 + 1)
        require(bytes.size <= 256 * 1024)
        row(bytes)
    }
}

internal fun sameLinkBlob(blobs: JsonObject, expected: String): ByteArray {
    require(expected.matches(Regex("[0-9a-f]{64}")))
    val chunks = blobs.getValue(expected).jsonArray
    require(chunks.size <= 160)
    val hex = chunks.joinToString("") {
        it.jsonPrimitive.content.also { chunk -> require(chunk.length <= 96 && chunk.matches(Regex("[0-9a-f]+"))) }
    }
    return hex.hexToByteArray().also { require(sha(it) == expected) { "artifact-mismatch" } }
}

internal data class SameLinkSourceBinding(val case: String, val files: Map<String, ByteArray>, val document: JsonObject) {
    val subject = arr(str("fixture"), str(case))
    val rich: ByteArray get() = files.getValue("fixture/rich")
    val stripped: ByteArray get() = files.getValue("fixture/stripped")
    val oracle: ByteArray get() = files.getValue("fixture/function-oracle.json")
    val functionEvidence: JsonObject get() = row(files.getValue("fixture/function-evidence.json"))
    val bytes: ByteArray get() = compact(document)
    val commitment: String get() = sha(bytes)

    fun verify(expected: String) {
        require(commitment == expected && document["subject"] == subject &&
            document.text("provider") == "call-pair-same-link-fixture-source-v1" &&
            document.text("policySha256") == SameLinkSourceFixture.policy) { "selected-binding-mismatch" }
        val policy = Path.of("docs/decisions/call-pair-same-link-source-v1.md")
        require(sha(Files.readAllBytes(policy)) == SameLinkSourceFixture.policy) { "identity-mismatch" }
        val artifacts = document.rows("artifacts")
        val material = artifacts.filter { it.text("role") !in setOf("reader-file", "producer-file") }
        require(material.all { it.text("path") in files }) { "dependency-unavailable" }
        require(material.map { it.text("path") } == files.keys.sorted()) { "artifact-mismatch" }
        require(artifacts.map { it.text("path") } == artifacts.map { it.text("path") }.distinct().sorted())
        val byId = artifacts.associateBy { it.text("id") }
        for (artifact in artifacts) {
            val path = artifact.text("path")
            require(artifact.text("id") == "a/$path" && artifact["step"] == JsonNull)
            files[path]?.let { data ->
                require(artifact.text("sha256") == sha(data) && artifact["bytes"] == JsonPrimitive(data.size))
            }
            val dependencies = artifact.getValue("inputs").jsonArray.map { it.jsonPrimitive.content }
            require(dependencies == dependencies.distinct().sorted() && dependencies.all { it in byId })
        }
        require(document.text("functionOracle") == "a/fixture/function-oracle.json" &&
            byId.getValue(document.text("functionOracle")).text("role") == "fixture-function-oracle")
        val identities = document.rows("identities").associateBy { it.text("id") }
        fun identity(id: String): String {
            val named = identities.getValue(id)
            val dependencies = named.getValue("files").jsonArray.map { key ->
                val artifact = byId.getValue(key.jsonPrimitive.content)
                arr(key, artifact.getValue("bytes"), artifact.getValue("sha256"))
            }
            return sha(compact(arr(str("identity-v1"), named, JsonArray(dependencies))))
        }
        for (role in listOf("dwarf", "machine")) {
            val binding = document.getValue(role).jsonObject
            val artifact = byId.getValue(binding.text("artifact"))
            val data = files.getValue(artifact.text("path"))
            val census = row(data)
            require(compact(census).contentEquals(data) && census["subject"] == subject &&
                census.text("role") == role && census["inputs"] == artifact["inputs"] &&
                census.text("policySha256") == SameLinkSourceFixture.policy)
            val reader = identity(binding.text("reader"))
            val producer = identity(binding.text("producer"))
            require(census.text("readerSha256") == reader && census.text("producerSha256") == producer)
            val preimage = arr(str("source-v1"), subject, str(reader), str(producer),
                str(SameLinkSourceFixture.policy), str("oracle"), str(role), str(sha(data)))
            require(binding.text("id") == "oracle-" + sha(compact(preimage)))
            val records = census.rows("records")
            require(records.map { it.text("id") }.distinct().size == records.size)
            require(records.all { it.text("id") == "records/" +
                sha(compact(arr(str("record-v1"), it.getValue("locator")))) })
            require((census.text("status") == "complete" && census["count"] == JsonPrimitive(records.size) &&
                census.rows("errors").isEmpty()) || (census.text("status") == "failed" &&
                census["count"] == JsonNull && census.rows("errors").isNotEmpty()))
        }
        val image = row(files.getValue("source/image.json"))
        require(image["subject"] == subject && image.text("imageBase") == "0x0" && image.text("loadBias") == "0x0")
        require(image.text("rich") == "a/fixture/rich" && image.text("stripped") == "a/fixture/stripped")
        val first = verifyLoads(rich, image.rows("richHeaders"))
        val second = verifyLoads(stripped, image.rows("strippedHeaders"))
        require(!rich.contentEquals(stripped) && first.size == second.size)
        require(first.indices.all { first[it].contentEquals(second[it]) }) { "twin-mismatch" }
    }

    fun census(role: String): JsonObject = row(files.getValue("source/$role.json"))

    private fun verifyLoads(data: ByteArray, expected: List<JsonObject>): List<ByteArray> {
        val elf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        require(elf.getInt(0) == 0x464c457f && data[4] == 2.toByte() && data[5] == 1.toByte() &&
            elf.getShort(16).toInt() == 2 && elf.getShort(18).toInt() == 62 &&
            elf.getShort(54).toInt() == 56 && elf.getShort(56).toInt() == expected.size)
        val firstHeader = elf.getLong(32).toInt()
        val executable = mutableListOf<Pair<ULong, ULong>>()
        val bases = mutableListOf<ULong>()
        val payloads = expected.mapIndexed { index, header ->
            val at = firstHeader + index * 56
            val kind = elf.getInt(at)
            val flags = elf.getInt(at + 4)
            val offset = elf.getLong(at + 8).toInt()
            val start = elf.getLong(at + 16).toULong()
            val physical = elf.getLong(at + 24).toULong()
            val size = elf.getLong(at + 32).toInt()
            val memory = elf.getLong(at + 40).toULong()
            val align = elf.getLong(at + 48).toULong()
            fun hex(value: ULong) = "0x" + value.toString(16)
            require(offset >= 0 && size >= 0 && size <= data.size - offset && kind == 1 &&
                memory >= size.toULong() && start + memory >= start)
            val payload = data.copyOfRange(offset, offset + size)
            require(header == obj(
                "index" to JsonPrimitive(index), "type" to JsonPrimitive(kind), "flags" to JsonPrimitive(flags),
                "fileOffset" to str(hex(offset.toULong())), "vaddr" to str(hex(start)), "paddr" to str(hex(physical)),
                "fileSize" to str(hex(size.toULong())), "memSize" to str(hex(memory)),
                "alignment" to str(hex(align)), "fileSha256" to str(sha(payload)),
            ))
            if (memory > 0uL) bases += start
            if (flags and 1 != 0) {
                require(flags and 4 != 0 && memory == size.toULong())
                executable += start to start + memory
            }
            if (offset == 0) {
                payload.fill(0, 40, 48)
                payload.fill(0, 60, 64)
            }
            payload
        }
        require(bases.min() == 0uL && executable == SameLinkSourceFixture.ranges)
        return payloads
    }

    companion object {
        fun author(case: String): SameLinkSourceBinding {
            val envelope = sameLinkResource("source/$case.json")
            val roles = sameLinkResource("source/producer-roles.json")
            val blobs = sameLinkResource("source/material.json")
            val files = envelope.getValue("files").jsonObject.mapValues { (_, hash) ->
                sameLinkBlob(blobs, hash.jsonPrimitive.content)
            }.toMutableMap()
            for (role in listOf("image", "dwarf", "machine")) {
                files["source/$role.json"] = compact(sameLinkResource("source/$case.$role.json"))
            }
            val functions = envelope.getValue("functions").jsonObject
            val evidencePath = "fixture/function-evidence.json"
            val oraclePath = "fixture/function-oracle.json"
            files[evidencePath] = compact(functions)
            files[oraclePath] = SameLinkSourceFixture.oracleBytes(
                files.getValue("fixture/rich"), files.getValue("fixture/stripped"), case, functions)
            fun evidence(path: String, role: String, inputs: List<String>) =
                JsonObject(sameLinkFileBinding(path, files.getValue(path)) + mapOf(
                    "id" to str("a/$path"), "role" to str(role), "step" to JsonNull,
                    "inputs" to JsonArray(inputs.sorted().map(::str))))
            val entries = envelope.rows("artifacts") + roles.rows("artifacts") + listOf(
                evidence(evidencePath, "inspection-evidence", listOf("a/fixture/rich", "a/source/image.json")),
                evidence(oraclePath, "fixture-function-oracle",
                    listOf("a/fixture/rich", "a/fixture/stripped", "a/$evidencePath", "a/source/image.json")),
            )
            val document = envelope - setOf("files", "functions", "reconstruction") + mapOf(
                "functionOracle" to str("a/$oraclePath"), "identities" to roles.getValue("identities"),
                "artifacts" to JsonArray(entries.sortedBy { it.text("path") }))
            return SameLinkSourceBinding(case, files, JsonObject(document))
        }
    }
}
