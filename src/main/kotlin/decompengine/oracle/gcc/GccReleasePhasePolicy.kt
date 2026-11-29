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
    private data class Mode(val exitCode: JsonElement, val commands: List<Command>)
    private data class Command(val argv: List<String>, val piped: Boolean)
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
                Mode(observed.getValue(name).jsonObject.getValue("exitCode"), commands)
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
            val transcript = normalizedStream(result.getValue("stderr").jsonObject)
            require(commands(transcript, strict = mode == "plan") == expected.commands)
        }
        return buildJsonObject {
            put("exitCode", raw.getValue("exitCode"))
            put("artifacts", raw.getValue("artifacts"))
            for (stream in listOf("stdout", "stderr")) {
                val bytes = normalizedStream(raw.getValue(stream).jsonObject).toByteArray(Charsets.ISO_8859_1)
                putJsonObject(stream) {
                    put("bytes", bytes.size)
                    put("sha256", OracleArtifacts.sha256(bytes))
                    put("base64", Base64.getEncoder().encodeToString(bytes))
                    put("normalizations", rules)
                }
            }
        }
    }

    // Latin-1 provides a reversible byte view. Number complete mkstemp stems independently for each stream.
    private fun normalizedStream(raw: JsonObject): String {
        require(raw.keys == setOf("bytes", "sha256", "base64"))
        val bytes = Base64.getDecoder().decode(raw.string("base64"))
        require(raw["bytes"] == JsonPrimitive(bytes.size) && raw.string("sha256") == OracleArtifacts.sha256(bytes))
        val text = bytes.toString(Charsets.ISO_8859_1)
        require(!reservedName.containsMatchIn(text)) { "raw stream contains a reserved normalized name" }
        val names = mutableMapOf<String, Int>()
        return temporaryName.replace(text) { match ->
            val suffix = match.groupValues[1]
            val number = names.getOrPut(match.value.removeSuffix(suffix)) { names.size + 1 }
            "<tmp-$number>$suffix"
        }
    }

    // #712 treats indented -### lines as commands; verbose output also contains indented diagnostics.
    private fun commands(text: String, strict: Boolean): List<Command> = buildList {
        for (line in text.lineSequence()) {
            if (!line.startsWith(' ') || line.isBlank()) continue
            val piped = line.endsWith(" |")
            val argv = try {
                words(if (piped) line.dropLast(2) else line)
            } catch (failure: IllegalArgumentException) {
                if (strict) throw failure
                continue
            }
            if (argv.firstOrNull() in tools) add(Command(argv, piped))
            else require(!strict) { "undeclared planned phase" }
        }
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
