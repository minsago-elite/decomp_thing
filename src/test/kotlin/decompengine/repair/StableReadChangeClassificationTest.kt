package decompengine.repair

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import kotlin.test.Test
import kotlin.test.assertFailsWith

/**
 * The real pinned reader, driven through its own callbacks: a change it observes after admission or while
 * revalidating an absence is a change, never an oversized or absent target (#536 receipts fail closed).
 */
class StableReadChangeClassificationTest {
    private fun withRoot(action: (Path) -> Unit) {
        val parent = Files.createDirectories(Path.of("build/test-tmp/stable-read-changes").toAbsolutePath())
        val root = Files.createTempDirectory(parent, "case-")
        try { action(root) } finally { root.toFile().deleteRecursively() }
    }

    @Test fun `growth past the limit after admission is a change while oversize at admission stays a budget refusal`() = withRoot { root ->
        val file = Files.createDirectories(root.resolve("job/reports")).resolve("model.json")
        Files.write(file, ByteArray(10))
        var armed = false
        // afterAuthorization precedes the size admission; the next cancellation check is inside the admitted read.
        assertFailsWith<StableFileChangedException> {
            readStableRegularFile(root, "job/reports/model.json", 16, afterAuthorization = { armed = true }, cancellationCheck = {
                if (armed) { armed = false; Files.write(file, ByteArray(32), StandardOpenOption.APPEND) }
            })
        }
        Files.write(file, ByteArray(40))
        assertFailsWith<RepairBudgetExceededException> { readStableRegularFile(root, "job/reports/model.json", 16) }
    }

    @Test fun `absence revalidation reports an appearing target or a replaced or vanished prefix as a change`() = withRoot { root ->
        for (case in listOf("appears", "replaced", "vanished", "absent")) {
            val directory = Files.createDirectories(root.resolve("$case/a"))
            var calls = 0
            // Checks: entry (1), two per traversed directory (2-5), then the first check of the absence revalidation (6).
            val check = {
                if (++calls == 6) when (case) {
                    "appears" -> { Files.writeString(directory.resolve("missing.txt"), "now"); Unit }
                    "replaced" -> { Files.move(directory, directory.resolveSibling("a-old")); Files.createDirectory(directory); Unit }
                    "vanished" -> Files.delete(directory)
                    else -> Unit
                }
            }
            if (case == "absent") {
                assertFailsWith<StableRegularFileAbsentException> { readStableRegularFile(root, "$case/a/missing.txt", 16, cancellationCheck = check) }
            } else {
                assertFailsWith<StableFileChangedException>(case) { readStableRegularFile(root, "$case/a/missing.txt", 16, cancellationCheck = check) }
            }
        }
    }
}
