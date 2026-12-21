package decompengine.oracle.structural

import decompengine.oracle.structural.SameLinkSourceFixture.arr
import decompengine.oracle.structural.SameLinkSourceFixture.compact
import decompengine.oracle.structural.SameLinkSourceFixture.obj
import decompengine.oracle.structural.SameLinkSourceFixture.row
import decompengine.oracle.structural.SameLinkSourceFixture.rows
import decompengine.oracle.structural.SameLinkSourceFixture.sha
import decompengine.oracle.structural.SameLinkSourceFixture.str
import decompengine.oracle.structural.SameLinkSourceFixture.text
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.*

internal fun sameLinkFileBinding(path: String, data: ByteArray) =
    obj("path" to str(path), "bytes" to JsonPrimitive(data.size), "sha256" to str(sha(data)))

internal data class SameLinkSourceBinding(val case: String, val files: Map<String, ByteArray>, val document: JsonObject) {
    val subject = arr(str("fixture"), str(case))
    val rich: ByteArray get() = files.getValue("fixture/rich")
    val stripped: ByteArray get() = files.getValue("fixture/stripped")
    val oracle: ByteArray get() = files.getValue("fixture/function-oracle.json")
    val bytes: ByteArray get() = compact(document)
    val commitment: String get() = sha(bytes)

    fun verify(expected: String) {
        require(commitment == expected && document["subject"] == subject &&
            document.text("provider") == "call-pair-same-link-fixture-source-v1" &&
            document.text("policySha256") == SameLinkSourceFixture.policy) { "selected-binding-mismatch" }
        val policy = Path.of("docs/decisions/call-pair-same-link-source-v1.md")
        require(sha(Files.readAllBytes(policy)) == SameLinkSourceFixture.policy) { "identity-mismatch" }
        val artifacts = document.rows("artifacts")
        require(artifacts.all { it.text("path") in files }) { "dependency-unavailable" }
        require(artifacts.map { it.text("path") } == files.keys.sorted()) { "artifact-mismatch" }
        val byId = artifacts.associateBy { it.text("id") }
        for (artifact in artifacts) {
            val path = artifact.text("path")
            val data = files.getValue(path)
            require(artifact.text("id") == "a/$path" && artifact["step"] == JsonNull &&
                artifact.text("sha256") == sha(data) && artifact["bytes"] == JsonPrimitive(data.size))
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
            val parent = Files.createDirectories(Path.of("build/tmp/same-link-fixtures")).toAbsolutePath()
            val workspace = Files.createTempDirectory(parent, "source-")
            val output = workspace.resolve("source")
            val process = ProcessBuilder("python3.12", "-B", "-m", "same_link_source.fixture_source", case,
                output.toString()).redirectErrorStream(true).redirectOutput(workspace.resolve("producer.log").toFile())
            val root = Path.of("").toAbsolutePath()
            process.environment()["PYTHONPATH"] = listOfNotNull(root.resolve("tests/oracle").toString(),
                process.environment()["PYTHONPATH"]).joinToString(File.pathSeparator)
            process.environment()["TMPDIR"] = parent.toString()
            val child = process.start()
            try {
                if (!child.waitFor(30, TimeUnit.SECONDS)) {
                    child.destroyForcibly()
                    error("authored fixture production timed out")
                }
                require(child.exitValue() == 0) { Files.readString(workspace.resolve("producer.log")) }
                val sourcePath = output.resolve("source/binding.json")
                val sourceBytes = Files.readAllBytes(sourcePath)
                val binding = row(sourceBytes)
                require(compact(binding).contentEquals(sourceBytes))
                val files = binding.rows("artifacts").associate { artifact ->
                    val relative = artifact.text("path")
                    require(relative.split('/').all { it.matches(Regex("[A-Za-z0-9._-]+")) && it !in listOf(".", "..") })
                    val path = output.resolve(relative)
                    require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && path.toRealPath() == path)
                    relative to Files.readAllBytes(path)
                }
                val oracle = SameLinkSourceFixture.oracleBytes(files.getValue("fixture/rich"),
                    files.getValue("fixture/stripped"), case == "excluded", case == "target-excluded")
                val path = "fixture/function-oracle.json"
                val entry = sameLinkFileBinding(path, oracle) + mapOf(
                    "id" to str("a/$path"), "role" to str("fixture-function-oracle"), "step" to JsonNull,
                    "inputs" to arr(str("a/fixture/rich"), str("a/fixture/stripped"), str("a/source/image.json")),
                )
                val document = binding + mapOf("functionOracle" to str("a/$path"),
                    "artifacts" to JsonArray((binding.rows("artifacts") + JsonObject(entry)).sortedBy { it.text("path") }))
                return SameLinkSourceBinding(case, files + mapOf(path to oracle), JsonObject(document))
            } finally {
                Files.walk(workspace).use { paths ->
                    paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
                }
            }
        }
    }
}
