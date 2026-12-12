package decompengine.oracle.gcc

import decompengine.oracle.core.OracleArtifacts
import decompengine.oracle.core.OracleJson
import decompengine.oracle.release.string
import java.util.Base64
import kotlinx.serialization.json.*

/** Compare authenticated raw driver observations with the exact invocations declared by the checked #712 contract. */
internal class GccReleasePhasePolicy(workflow: String, declaration: JsonObject, reference: JsonObject) {
    private val rules = JsonArray(listOf(JsonPrimitive("temporary-file-names")))
    private val temporaryName = Regex("""/tmp/cc[A-Za-z0-9]{6}(\.[A-Za-z0-9]+)?""")
    private val reservedName = Regex("""<tmp-[0-9]+>""")
    private val tools = buildSet {
        val identities = declaration.getValue("phaseTools").jsonObject
        for (role in listOf("compile", "assemble", "link")) {
            val tool = identities.getValue(role).jsonObject
            add(tool.string("path"))
            tool["invokedAs"]?.let { add(it.jsonPrimitive.content) }
        }
    }
    private data class Mode(val exitCode: JsonElement, val lines: List<TranscriptLine>)
    private sealed interface TranscriptLine
    private data class Command(val argv: List<String>, val piped: Boolean) : TranscriptLine
    private data class Diagnostic(val text: String) : TranscriptLine
    private val cases: Map<String, Map<String, Mode>>

    init {
        val policy = declaration.getValue("invocationPolicy").jsonObject
        val rule = policy.getValue("temporaryNames").jsonObject
        require(rule == reference.getValue("normalizations").jsonObject.getValue("temporary-file-names"))
        require(rule.string("pattern") == temporaryName.pattern && policy.string("mode") == "closed")
        val captures = reference.getValue("cases").jsonArray.map { it.jsonObject }
            .associateBy { it.string("id") }
        val declarations = declaration.getValue("cases").jsonArray.map { it.jsonObject }
        require(declarations.map { it.string("id") } == captures.keys.toList())
        cases = declarations.associate { case ->
            val id = case.string("id")
            val capture = captures.getValue(id)
            require(capture.getValue("normalizations") == rules)
            val observed = capture.getValue("observed").jsonObject
            require(case.string("referenceObservationSha256") == OracleArtifacts.sha256(OracleJson.canonicalBytes(observed)))
            val invocations = case.getValue("phaseInvocations").jsonObject
            val modes = mapOf("plan" to "planned", "executedPhases" to "verbose").mapValues { (name, declared) ->
                val commands = invocations.getValue(declared).jsonArray.map { command ->
                    val fields = command.jsonObject
                    Command(fields.getValue("argv").jsonArray.map { it.jsonPrimitive.content },
                        fields.getValue("stdoutPipedToNextPhase").jsonPrimitive.boolean)
                }
                require(commands.isNotEmpty())
                val result = observed.getValue(name).jsonObject
                val bytes = authenticatedBytes(result.getValue("stderr").jsonObject)
                Mode(result.getValue("exitCode"), referenceLines(bytes, commands, verbose = name == "executedPhases"))
            }
            "$workflow/$id" to modes
        }
    }

    fun project(id: String, raw: JsonObject): JsonObject {
        val modes = cases[id] ?: return raw
        require(raw.keys == setOf("exitCode", "stdout", "stderr", "artifacts") + modes.keys)
        for ((mode, expected) in modes) {
            val result = raw.getValue(mode).jsonObject
            require(result.keys == setOf("exitCode", "stderr") && result["exitCode"] == expected.exitCode)
            val transcript = rawStream(result.getValue("stderr").jsonObject).split('\n')
            val ordered = if (mode == "executedPhases" && id.endsWith("/compile-pipe")) {
                orderPipedAssemblerBanner(transcript, expected.lines)
            } else transcript
            verifyTranscript(ordered, expected.lines)
        }
        return buildJsonObject {
            put("exitCode", raw.getValue("exitCode"))
            put("artifacts", raw.getValue("artifacts"))
            for (stream in listOf("stdout", "stderr")) {
                val bytes = StreamNames().text(rawStream(raw.getValue(stream).jsonObject)).toByteArray(Charsets.ISO_8859_1)
                putJsonObject(stream) {
                    put("bytes", bytes.size)
                    put("sha256", OracleArtifacts.sha256(bytes))
                    put("base64", Base64.getEncoder().encodeToString(bytes))
                    put("normalizations", rules)
                }
            }
        }
    }

    // Latin-1 is a reversible view of the authenticated bytes, including non-UTF-8 diagnostics.
    private fun authenticatedBytes(stream: JsonObject): String {
        val bytes = Base64.getDecoder().decode(stream.string("base64"))
        require(stream["bytes"] == JsonPrimitive(bytes.size) && stream.string("sha256") == OracleArtifacts.sha256(bytes))
        return bytes.toString(Charsets.ISO_8859_1)
    }

    private fun rawStream(raw: JsonObject): String {
        require(raw.keys == setOf("bytes", "sha256", "base64"))
        return authenticatedBytes(raw).also(::rejectPlaceholder)
    }

    private fun rejectPlaceholder(text: String) {
        require(!reservedName.containsMatchIn(text)) { "candidate supplied a reserved normalized name" }
    }

    private inner class StreamNames {
        private val stems = mutableMapOf<String, Int>()

        private fun replace(match: MatchResult): String {
            val suffix = match.groupValues[1]
            val ordinal = stems.getOrPut(match.value.removeSuffix(suffix)) { stems.size + 1 }
            return "<tmp-$ordinal>$suffix"
        }

        fun text(value: String) = temporaryName.replace(value, ::replace)

        fun argument(decoded: String): String {
            rejectPlaceholder(decoded)
            // A phase operand may also be the value of an option, e.g. -plugin-opt=-fresolution=/tmp/ccXXXXXX.res.
            val start = decoded.lastIndexOf('=') + 1
            val path = temporaryName.matchEntire(decoded.substring(start)) ?: return decoded
            return decoded.take(start) + replace(path)
        }
    }

    private fun indented(line: String) = line.startsWith(' ') || line.startsWith('\t')

    // Only the authenticated reference can designate an indented line as diagnostic text.
    // Reconcile its command slots with the independently pinned #712 argument vectors.
    private fun referenceLines(text: String, commands: List<Command>, verbose: Boolean): List<TranscriptLine> {
        val lines = buildList {
            for (line in text.split('\n')) {
                if (!indented(line) || line.isBlank()) {
                    add(Diagnostic(line))
                    continue
                }
                val command = try {
                    command(line)
                } catch (_: IllegalArgumentException) {
                    null
                }
                if (command != null && command.argv.firstOrNull() in tools) {
                    add(command)
                } else {
                    require(verbose)
                    add(Diagnostic(line))
                }
            }
        }
        require(lines.filterIsInstance<Command>() == commands)
        return lines
    }

    // The piped assembler and cc1 share stderr until the driver resumes after waiting for both.
    private fun orderPipedAssemblerBanner(actual: List<String>, reference: List<TranscriptLine>): List<String> {
        require(actual.size == reference.size) { "unexpected pipe transcript length" }
        val first = reference.indexOfLast { it is Command } + 1
        val footer = reference.indexOfFirst { it is Diagnostic && it.text.startsWith("COMPILER_PATH=") }
        val banner = (reference.getOrNull(first) as? Diagnostic)?.text
        require(first in 1 until footer && banner != null && banner.startsWith("GNU assembler version "))
        val position = actual.indexOf(banner)
        require(position in first until footer) { "missing or misplaced assembler banner" }
        if (position == first) return actual
        return actual.toMutableList().apply { add(first, removeAt(position)) }
    }

    private fun verifyTranscript(actual: List<String>, lines: List<TranscriptLine>) {
        val names = StreamNames()
        val pending = lines.iterator()
        for (line in actual) {
            require(pending.hasNext()) { "unexpected transcript line" }
            when (val expected = pending.next()) {
                is Diagnostic -> require(names.text(line) == expected.text) { "unexpected transcript text" }
                is Command -> {
                    require(indented(line)) { "missing phase command indentation" }
                    val parsed = command(line)
                    require(parsed.piped == expected.piped && parsed.argv.map(names::argument) == expected.argv) {
                        "phase invocation differs from the declared command"
                    }
                }
            }
        }
        require(!pending.hasNext()) { "incomplete phase transcript" }
    }

    private fun command(line: String): Command {
        val piped = line.endsWith(" |")
        return Command(words(if (piped) line.dropLast(2) else line), piped)
    }

    /** Decode quoted argv without shell expansion or execution, as in the #712 transcript reader. */
    private fun words(line: String): List<String> = buildList {
        val word = StringBuilder()
        var quote: Char? = null
        var started = false
        var i = 0
        while (i < line.length) {
            val ch = line[i++]
            when {
                quote == '\'' -> if (ch == '\'') quote = null else word.append(ch)
                ch == '\\' -> {
                    require(i < line.length)
                    val next = line[i++]
                    if (quote == '"' && next != '"' && next != '\\') word.append('\\')
                    word.append(next)
                    started = true
                }
                quote == '"' -> if (ch == '"') quote = null else word.append(ch)
                ch == '\'' || ch == '"' -> { quote = ch; started = true }
                ch == ' ' || ch == '\t' -> if (started) { add(word.toString()); word.clear(); started = false }
                else -> { word.append(ch); started = true }
            }
        }
        require(quote == null)
        if (started) add(word.toString())
    }
}
