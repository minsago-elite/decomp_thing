package decompengine.oracle.fulltree

import decompengine.oracle.core.OracleJson
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.system.exitProcess

/** A reviewed manifest may explain a new identity, never waive a metric or population check. */
data class BaselineMismatchAllowance(val mismatchId: String, val reason: String, val reviewReference: String) {
    init {
        require(Regex("[a-z]+-[a-z-]+-[0-9a-f]{32}").matches(mismatchId))
        require(reason.isNotBlank() && reviewReference.isNotBlank())
    }
}

internal enum class BaselineGateStatus { PASSED, FAILED }

internal data class BaselineGateResult(
    val subsystem: String,
    val status: BaselineGateStatus,
    val detail: String,
)

internal data class BaselineGateReport(val comparisons: List<BaselineGateResult>) {
    val passed: Boolean get() = comparisons.all { it.status == BaselineGateStatus.PASSED }
    fun toJson(): JsonObject = JsonObject(mapOf(
        "schemaVersion" to JsonPrimitive(1),
        "passed" to JsonPrimitive(passed),
        "comparisons" to JsonArray(comparisons.map {
            JsonObject(mapOf(
                "subsystem" to JsonPrimitive(it.subsystem),
                "status" to JsonPrimitive(it.status.name),
                "detail" to JsonPrimitive(it.detail),
            ))
        }),
    ))
}

/**
 * The manifest is a trusted, reviewed input (not evidence supplied by the candidate).
 * Its explicit artifact digests must come from the baseline producers/accepted checkpoint.
 * This gate compares report bytes; it does not authorize raw-input or release qualification.
 */
object FullTreeBaselineRegressionCli {
    @JvmStatic
    fun main(args: Array<String>) {
        val report = try {
            require(args.size == 2) { "usage: <reviewed-manifest.json> <existing-private-scratch-parent>" }
            val manifest = Path.of(args[0]).toAbsolutePath().normalize()
            val scratch = Path.of(args[1]).toAbsolutePath().normalize()
            val bytes = Files.newInputStream(manifest, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use {
                it.readNBytes(4 * 1024 * 1024 + 1)
            }
            val document = OracleJson.parse(bytes) as JsonObject
            compare(document, manifest.parent, scratch)
        } catch (failure: Exception) {
            BaselineGateReport(listOf(BaselineGateResult("manifest", BaselineGateStatus.FAILED,
                failureDetail(failure))))
        }
        print(OracleJson.canonicalBytes(report.toJson()).toString(Charsets.UTF_8))
        if (!report.passed) exitProcess(1)
    }

    private fun failureDetail(failure: Exception): String =
        generateSequence<Throwable>(failure) { it.cause }
            .take(4)
            .map { (it.message ?: it.javaClass.simpleName).take(512) }
            .distinct()
            .joinToString(": ")

    internal fun compare(document: JsonObject, base: Path, scratch: Path): BaselineGateReport {
        require(document.keys == setOf("schemaVersion", "function", "data", "call"))
        require(document.controlLong("schemaVersion") == 1L)
        return BaselineGateReport(listOf("function", "data", "call").map { subsystem ->
            try {
                val inputs = document.controlObject(subsystem)
                require(inputs.keys == setOf("current", "accepted", "allowances"))
                val current = inputs.controlObject("current")
                val accepted = inputs.controlObject("accepted")
                val expectedFields = setOf("path", "artifactSha256") +
                    if (subsystem == "data") emptySet() else setOf("truthIndexSha256")
                require(current.keys == expectedFields && accepted.keys == expectedFields)
                val allowances = inputs.controlObject("allowances").mapValues { (id, value) ->
                    val record = value as JsonObject
                    require(record.keys == setOf("reason", "reviewReference"))
                    BaselineMismatchAllowance(id, record.controlString("reason"), record.controlString("reviewReference"))
                }
                val currentPath = base.resolve(current.controlString("path")).normalize()
                val acceptedPath = base.resolve(accepted.controlString("path")).normalize()
                val currentHash = current.controlString("artifactSha256")
                val acceptedHash = accepted.controlString("artifactSha256")
                when (subsystem) {
                    "function" -> FullTreeFunctionBaselineSqlite.requireNoRegression(
                        currentPath, currentHash, current.controlString("truthIndexSha256"),
                        acceptedPath, acceptedHash, accepted.controlString("truthIndexSha256"), scratch,
                        allowances = allowances,
                    )
                    "data" -> FullTreeDataBaselineSqlite.requireNoRegression(
                        currentPath, currentHash, acceptedPath, acceptedHash, scratch, allowances = allowances,
                    )
                    "call" -> FullTreeCallBaselineSqlite.requireNoRegression(
                        currentPath, currentHash, current.controlString("truthIndexSha256"),
                        acceptedPath, acceptedHash, accepted.controlString("truthIndexSha256"), scratch,
                        allowances = allowances,
                    )
                }
                BaselineGateResult(subsystem, BaselineGateStatus.PASSED, "no unexplained regression")
            } catch (failure: Exception) {
                BaselineGateResult(subsystem, BaselineGateStatus.FAILED, failureDetail(failure))
            }
        })
    }
}
