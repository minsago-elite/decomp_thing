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
        // Existing callers still see the budget refusal they always saw; the subtype records that it grew after admission.
        val grown = assertFailsWith<RepairBudgetExceededException> {
            readStableRegularFile(root, "job/reports/model.json", 16, afterAuthorization = { armed = true }, cancellationCheck = {
                if (armed) { armed = false; Files.write(file, ByteArray(32), StandardOpenOption.APPEND) }
            })
        }
        kotlin.test.assertTrue(grown is PostAdmissionGrowthException, "$grown")
        Files.write(file, ByteArray(40))
        val admitted = assertFailsWith<RepairBudgetExceededException> { readStableRegularFile(root, "job/reports/model.json", 16) }
        kotlin.test.assertFalse(admitted is PostAdmissionGrowthException)
    }

    @Test fun `absence revalidation reports an appearing target or a replaced or vanished prefix as a change`() = withRoot { root ->
        for (case in listOf("appears", "replaced", "vanished", "unreadable", "absent")) {
            val directory = Files.createDirectories(root.resolve("$case/a"))
            if (case == "replaced") Files.createDirectory(directory.resolveSibling("a-spare"))
            var calls = 0
            // Checks: entry (1), two per traversed directory (2-5), then the first check of the absence revalidation (6).
            val check = {
                if (++calls == 6) when (case) {
                    "appears" -> { Files.writeString(directory.resolve("missing.txt"), "now"); Unit }
                    // Same-parent renames preserve the parent's link count during revalidation.
                    "replaced" -> {
                        Files.move(directory, directory.resolveSibling("a-old"))
                        Files.move(directory.resolveSibling("a-spare"), directory)
                        Unit
                    }
                    "vanished" -> { Files.move(directory, directory.resolveSibling("a-old")); Unit }
                    "unreadable" -> Files.setPosixFilePermissions(directory.parent, emptySet())
                    else -> Unit
                }
            }
            val failure = try {
                kotlin.test.assertFails(case) { readStableRegularFile(root, "$case/a/missing.txt", 16, cancellationCheck = check) }
            } finally { Files.setPosixFilePermissions(directory.parent, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")) }
            when (case) {
                // The same plain argument refusal / I/O failure existing callers saw, as evidence-carrying subtypes.
                "appears", "replaced" -> kotlin.test.assertTrue(failure is AbsenceRevalidationChangedException && failure !is StableFileChangedException, "$case $failure")
                // Still the syscall failure (operation and errno) existing callers saw, as the evidence subtype.
                "vanished" -> kotlin.test.assertTrue(failure is decompengine.acp.LinuxPinnedBindingChangedException &&
                    failure.errno == decompengine.acp.LinuxFilesystemSyscalls.ENOENT, "$case $failure")
                // EACCES proves nothing about the binding: the original syscall failure propagates unchanged.
                "unreadable" -> kotlin.test.assertTrue(failure is decompengine.acp.LinuxSyscallException && failure.errno == 13, "$case $failure")
                else -> kotlin.test.assertTrue(failure is StableRegularFileAbsentException, "$case $failure")
            }
        }
    }

    @Test fun `path revalidation after a read is a change only with evidence and keeps its type for existing callers`() = withRoot { root ->
        for (case in listOf("renamed", "unreadable")) {
            val directory = Files.createDirectories(root.resolve("$case/a"))
            Files.write(directory.resolve("file.txt"), ByteArray(4))
            val failure = try {
                assertFailsWith<StableFileChangedException>(case) {
                    readStableRegularFile(root, "$case/a/file.txt", 16, afterRead = {
                        if (case == "renamed") Files.move(directory, directory.resolveSibling("b"))
                        else Files.setPosixFilePermissions(directory.parent, emptySet())
                    })
                }
            } finally { Files.setPosixFilePermissions(root.resolve(case), java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")) }
            // ENOENT is evidence of a changed binding; EACCES is not, so a receipt can tell it apart by subtype.
            kotlin.test.assertEquals(case == "unreadable", failure is StableRevalidationUnavailableException, "$case $failure")
        }
    }
}
