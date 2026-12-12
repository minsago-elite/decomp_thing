package decompengine.oracle.fulltree

import java.nio.file.Files
import java.nio.file.Path

/** Test-input-only driver: regenerate current reports with the checked-out production producers. */
object FullTreeBaselineFixtureGeneratorCli {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 1) { "usage: <fresh output directory>" }
        val output = Path.of(args[0]).toAbsolutePath().normalize()
        Files.createDirectory(output)
        val reports = mapOf(
            "function" to FullTreeFunctionBaselineSqliteTest().generateRegressionFixture(output.resolve("function-input")),
            "data" to FullTreeDataBaselineSqliteTest().generateRegressionFixture(output.resolve("data-input")),
            "call" to FullTreeCallBaselineSqliteTest().generateRegressionFixture(output.resolve("call-input")),
        )
        for ((name, report) in reports) {
            Files.copy(report, output.resolve("$name.json"))
        }
    }
}
