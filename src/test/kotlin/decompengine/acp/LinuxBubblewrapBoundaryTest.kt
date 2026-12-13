package decompengine.acp

import decompengine.testing.ChildJvm
import org.junit.jupiter.api.extension.ExtendWith
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentCancellation
import decompengine.agent.AgentExecutionException
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import org.junit.jupiter.api.AfterAll
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.FileAlreadyExistsException
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.UserDefinedFileAttributeView
import java.security.MessageDigest
import java.time.Duration
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.io.path.createTempDirectory
import kotlin.io.path.writeText
import kotlinx.coroutines.runBlocking
import com.agentclientprotocol.protocol.AcpExpectedError
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

@ExtendWith(AcpHostMountChurnRestartReport::class)
class LinuxBubblewrapBoundaryTest {
    @Test
    fun `mount event witness retains original phase and sticky refusal never queries again`() {
        for (phase in listOf("CHECKPOINT", "CONTROL_ADMISSION", "REFRESH")) {
            LinuxFilesystemSyscalls.MountMetadataPollScratch(scriptedManifestPollHandle(-203)).use { scratch ->
                val check = newMountEventCheck(scratch)
                recordMountAdmissionFacts(check, 12, 2, true, false)
                val admitted = phase != "CHECKPOINT"
                if (admitted) markMountAdmissionComplete(check)
                var calls = 0
                val unchanged = scriptedManifestMountPoll(scratch) { buffer ->
                    calls++; buffer.setShort(6, 8); 0
                }
                admitMountObservation(check, unchanged, phase)
                assertEquals(null, mountCheckField(check, "firstEventPhase"))
                assertEquals(null, mountCheckField(check, "firstEventDiagnostic"))
                val changed = scriptedManifestMountPoll(scratch) { buffer ->
                    calls++; buffer.setShort(6, 0x800a.toShort()); Int.MAX_VALUE
                }
                val first = assertFailsWith<IOException> { admitMountObservation(check, changed, phase) }
                assertEquals("host mounts changed during runtime manifest", first.message)
                val diagnostic = mountDiagnostic(first)
                val timing = (diagnostic as AcpMountEventWitness).timingRecord
                assertEquals(timing, validatedAcpMountTiming(timing))
                assertTrue(requireNotNull(timing).contains("cleanPolls=1"))
                assertTrue("createdNs=${mountCheckField(check, "createdNs")}" in timing)
                assertTrue("lastCleanNs=${mountCheckField(check, "lastCleanNs")}" in timing)
                assertTrue("firstObservedNs=${mountCheckField(check, "firstObservedNs")}" in timing)
                assertEquals(!admitted, "admittedNs=NA" in timing)
                val message = requireNotNull(diagnostic.message)
                assertTrue(message.contains("phase=$phase "))
                assertTrue(message.contains("generation=" +
                    if (phase == "REFRESH") "MISMATCH_ALREADY_OBSERVED" else "NOT_EVALUATED"))
                assertTrue(message.endsWith("outcome=EVENT rc=2147483647 revents=32778 errno=NA"))
                val admission = "mount-admission-v1 stage=${if (admitted) "ADMITTED" else "CONSTRUCTING"} " +
                    "initialMounts=12 initialControls=2 owner=true initialFast=false"
                assertEquals(admission, mountCheckField(diagnostic, "admissionContext"))
                assertEquals(1, first.suppressed.size)
                markMountAdmissionComplete(check)
                recordMountAdmissionFacts(check, 99, 99, false, true)
                scratch.close() // Any additional poll would now throw, not reproduce the event.
                val sticky = assertFailsWith<IOException> { requireMountEventUnchanged(check, "REFRESH") }
                assertEquals(first.message, sticky.message)
                assertTrue(mountDiagnostic(sticky) === diagnostic)
                assertEquals(timing, (mountDiagnostic(sticky) as AcpMountEventWitness).timingRecord)
                assertEquals(1L, mountCheckField(check, "cleanPollCount"))
                assertEquals(admission, mountCheckField(mountDiagnostic(sticky), "admissionContext"))
                assertEquals(1, sticky.suppressed.size)
                assertEquals(2, calls)
                assertTrue(mountCheckField(check, "firstEventDiagnostic") === diagnostic)
            }
        }
    }

    @Test
    fun `mount query diagnostics preserve primary cleanup and nonsticky unavailable facts`() {
        LinuxFilesystemSyscalls.MountMetadataPollScratch(scriptedManifestPollHandle(-204)).use { scratch ->
            val check = newMountEventCheck(scratch)
            recordMountAdmissionFacts(check, 7, 0, false, true)
            var calls = 0
            for (events in listOf(16, 32, 65535)) {
                val failure = assertFailsWith<IOException> {
                    scriptedManifestMountPoll(scratch) { buffer -> calls++; buffer.setShort(6, events.toShort()); 1 }
                }
                assertTrue(failure.suppressed.isEmpty())
                attachMountPollFailure(check, failure, "CONTROL_ADMISSION")
                attachMountPollFailure(check, failure, "CHECKPOINT") // Retain one witness per primary.
                assertEquals(1, failure.suppressed.size)
                val timing = requireNotNull((mountDiagnostic(failure) as AcpMountEventWitness).timingRecord)
                assertEquals(timing, validatedAcpMountTiming(timing))
                assertEquals(events == 16, "admittedNs=NA" in timing)
                assertEquals(events == 16, "lastCleanNs=NA" in timing)
                assertTrue(requireNotNull(mountDiagnostic(failure).message).endsWith(
                    "outcome=INVALID_DESCRIPTOR rc=1 revents=$events errno=NA"))
                assertTrue(requireNotNull(mountDiagnostic(failure).message).contains("phase=CONTROL_ADMISSION "))
                assertEquals("mount-admission-v1 stage=${if (events == 16) "CONSTRUCTING" else "ADMITTED"} " +
                    "initialMounts=7 initialControls=0 owner=false initialFast=true",
                    mountCheckField(mountDiagnostic(failure), "admissionContext"))
                markMountAdmissionComplete(check)
                val cleanup = AcpCleanupProofFailure("authored later cleanup failure")
                failure.addSuppressed(cleanup)
                assertTrue(failure.suppressed[1] === cleanup)
                attachMountPollFailure(check, failure, "REFRESH") // Consumed before cleanup was added.
                assertEquals(2, failure.suppressed.size)
                assertEquals("mountinfo event descriptor is invalid", failure.message)
                admitMountObservation(check, 0L, "CHECKPOINT") // Query refusal must not latch an event.
            }
            val syscall = assertFailsWith<LinuxSyscallException> {
                scriptedManifestMountPoll(scratch) { calls++; com.sun.jna.Native.setLastError(Int.MIN_VALUE); Int.MIN_VALUE }
            }
            attachMountPollFailure(check, syscall, "CHECKPOINT")
            assertEquals(Int.MIN_VALUE, syscall.errno)
            assertTrue(requireNotNull(mountDiagnostic(syscall).message).endsWith(
                "outcome=SYSCALL_ERROR rc=-2147483648 revents=NA errno=-2147483648"))
            assertEquals("mount-admission-v1 stage=ADMITTED initialMounts=7 initialControls=0 owner=false initialFast=true",
                mountCheckField(mountDiagnostic(syscall), "admissionContext"))
            val cause = IOException("authored private cause text")
            val primary = IOException("authored private query text", cause)
            val observed = try {
                scriptedManifestMountPoll(scratch) { calls++; throw primary }
                error("query failure unexpectedly returned")
            } catch (failure: Throwable) {
                attachMountPollFailure(check, failure, "REFRESH")
                failure
            }
            assertTrue(observed === primary)
            assertTrue(observed.cause === cause)
            assertTrue(observed.suppressed.isEmpty()) // Unowned failure: unavailable, omitted.
            assertEquals(null, mountCheckField(check, "firstEventPhase"))
            assertEquals(null, mountCheckField(check, "firstEventDiagnostic"))
            scratch.close()
            val closed = assertFailsWith<IllegalStateException> { requireMountEventUnchanged(check, "CHECKPOINT") }
            assertEquals("mount event poll scratch is closed", closed.message)
            assertTrue(closed.suppressed.isEmpty()) // No fresh-owned poll token; preserve unchanged.
            assertEquals(5, calls)
        }
    }

    @Test
    fun `mount diagnostics are bounded stackless best effort and never cleanup authority`() {
        LinuxFilesystemSyscalls.MountMetadataPollScratch(scriptedManifestPollHandle(-205)).use { scratch ->
            val check = newMountEventCheck(scratch)
            check.javaClass.getDeclaredField("createdNs").apply { isAccessible = true }.setLong(check, Long.MIN_VALUE)
            check.javaClass.getDeclaredField("cleanPollCount").apply { isAccessible = true }.setLong(check, Long.MAX_VALUE - 1)
            repeat(2) { admitMountObservation(check, 0L, "CHECKPOINT") }
            assertEquals(Long.MAX_VALUE, mountCheckField(check, "cleanPollCount"))
            val failure = assertFailsWith<IOException> { admitMountObservation(check, (1L shl 32) or 10L, "REFRESH") }
            val diagnostic = mountDiagnostic(failure)
            assertEquals(null, mountCheckField(diagnostic, "admissionContext")) // No authored admission facts.
            val timing = requireNotNull((diagnostic as AcpMountEventWitness).timingRecord)
            assertEquals(timing, validatedAcpMountTiming(timing))
            assertTrue("createdNs=-9223372036854775808 admittedNs=NA" in timing)
            assertTrue(timing.endsWith("cleanPolls=9223372036854775807"))
            val text = requireNotNull(diagnostic.message)
            assertTrue(text.length <= 512 && text.all { it.code in 32..126 })
            assertEquals(null, diagnostic.cause)
            assertTrue(diagnostic.stackTrace.isEmpty())
            diagnostic.addSuppressed(IOException("not retained"))
            assertTrue(diagnostic.suppressed.isEmpty())
            assertFalse(AcpCleanupProofFailure::class.java.isInstance(diagnostic))
            val disabled = MountDiagnosticSuppressionDisabled()
            attachMountPollFailure(check, disabled, "CHECKPOINT")
            assertTrue(disabled.suppressed.isEmpty())
            assertEquals("authored suppression disabled", disabled.message)
            val crowded = IOException("authored crowded primary")
            val cleanups = List(9) { IOException("authored cleanup $it") }
            cleanups.forEach(crowded::addSuppressed)
            val owned = assertFailsWith<IOException> {
                scriptedManifestMountPoll(scratch) { buffer -> buffer.setShort(6, 32); 1 }
            }
            attachMountPollFailure(check, crowded, "CHECKPOINT")
            assertEquals(cleanups, crowded.suppressed.toList()) // Diagnostic omission never replaces facts.
            assertTrue(owned.suppressed.isEmpty()) // Foreign identity did not claim the owned token.
            attachMountPollFailure(check, owned, "CHECKPOINT")
            assertEquals(1, owned.suppressed.size)
            assertTrue(requireNotNull(mountDiagnostic(owned).message).endsWith(
                "outcome=INVALID_DESCRIPTOR rc=1 revents=32 errno=NA"))
            attachMountPollFailure(check, crowded, "REFRESH")
            assertEquals(cleanups, crowded.suppressed.toList())
            val containsCleanup = Class.forName("decompengine.acp.AcpAgentHarnessKt")
                .getDeclaredMethod("containsCleanupProofFailure", Throwable::class.java)
            assertEquals(false, invokePrivate(null, containsCleanup, failure))
            val cleanup = AcpCleanupProofFailure("authored later cleanup")
            failure.addSuppressed(cleanup)
            assertTrue(failure.suppressed[0] === diagnostic && failure.suppressed[1] === cleanup)
            assertEquals(true, invokePrivate(null, containsCleanup, failure))
            // Fault only diagnostic metadata after the real event latch; refusal must survive.
            check.javaClass.getDeclaredField("firstEventDiagnostic").apply { isAccessible = true }.set(check, null)
            check.javaClass.getDeclaredField("firstEventPhase").apply { isAccessible = true }.set(check, null)
            val lostDiagnostic = assertFailsWith<IOException> { requireMountEventUnchanged(check, "CHECKPOINT") }
            assertEquals("host mounts changed during runtime manifest", lostDiagnostic.message)
            assertTrue(lostDiagnostic.suppressed.isEmpty())
        }
    }

    private class MountDiagnosticSuppressionDisabled : Throwable("authored suppression disabled", null, false, false)

    private fun newMountEventCheck(scratch: LinuxFilesystemSyscalls.MountMetadataPollScratch): Any =
        Class.forName("decompengine.acp.RuntimePrivateControlScope\$MountEventCheck")
            .getDeclaredConstructor(LinuxFilesystemSyscalls.MountMetadataPollScratch::class.java)
            .apply { isAccessible = true }.newInstance(scratch)

    private fun mountEventPhase(name: String): Any =
        Class.forName("decompengine.acp.RuntimePrivateControlScope\$MountEventPhase").enumConstants
            .single { (it as Enum<*>).name == name }

    private fun admitMountObservation(check: Any, observation: Long, phase: String) {
        val value = mountEventPhase(phase)
        invokePrivate(check, check.javaClass.getDeclaredMethod("requireObservation", java.lang.Long.TYPE, value.javaClass), observation, value)
    }

    private fun requireMountEventUnchanged(check: Any, phase: String) {
        val value = mountEventPhase(phase)
        invokePrivate(check, check.javaClass.getDeclaredMethod("requireUnchanged", value.javaClass), value)
    }

    private fun attachMountPollFailure(check: Any, failure: Throwable, phase: String) {
        val value = mountEventPhase(phase)
        invokePrivate(check, check.javaClass.getDeclaredMethod("attachPollFailure", Throwable::class.java, value.javaClass), failure, value)
    }

    private fun mountCheckField(check: Any, name: String): Any? =
        check.javaClass.getDeclaredField(name).apply { isAccessible = true }.get(check)

    private fun recordMountAdmissionFacts(check: Any, mounts: Int, controls: Int, owner: Boolean, fast: Boolean) {
        invokePrivate(check, check.javaClass.getDeclaredMethod("recordAdmissionFacts", java.lang.Integer.TYPE,
            java.lang.Integer.TYPE, java.lang.Boolean.TYPE, java.lang.Boolean.TYPE), mounts, controls, owner, fast)
    }

    private fun markMountAdmissionComplete(check: Any) {
        invokePrivate(check, check.javaClass.getDeclaredMethod("markAdmissionComplete"))
    }

    private fun mountDiagnostic(failure: Throwable): Throwable = failure.suppressed.single {
        it.javaClass.name == "decompengine.acp.RuntimePrivateControlScope\$MountEventDiagnostic"
    }

    private fun scriptedManifestMountPoll(
        scratch: LinuxFilesystemSyscalls.MountMetadataPollScratch,
        query: (com.sun.jna.Memory) -> Int,
    ): Long = invokePrivate(scratch, scratch.javaClass.getDeclaredMethod("pollWith", Function1::class.java), query) as Long

    @Test
    fun `manifest statx scratch owns failed construction and transfers only admitted storage`() {
        for (primary in listOf<Throwable>(IOException("scripted initial checkpoint failure"), AssertionError("scripted constructor failure"))) {
            var owned: LinuxFilesystemSyscalls.StatxIdentityScratch? = null
            val cleanup = IOException("scripted statx cleanup failure")
            val memory = ManifestStatxMemory(cleanup)
            val observed = try {
                initializeManifestStatxScratch { scratch ->
                    owned = scratch
                    replaceManifestStatxMemory(scratch, memory)
                    throw primary
                }
                error("failed admission unexpectedly returned")
            } catch (failure: Throwable) { failure }
            assertTrue(observed === primary)
            assertEquals(listOf(cleanup), observed.suppressed.toList())
            assertEquals(1, memory.closes)
            assertFailsWith<IllegalStateException> { checkNotNull(owned).identity(-401) }
            checkNotNull(owned).close()
            assertEquals(1, memory.closes)
        }
        var transferred: LinuxFilesystemSyscalls.StatxIdentityScratch? = null
        val memory = ManifestStatxMemory()
        assertEquals("admitted", initializeManifestStatxScratch { scratch ->
            transferred = scratch
            replaceManifestStatxMemory(scratch, memory)
            assertEquals(0, memory.closes)
            "admitted"
        })
        assertEquals(0, memory.closes)
        checkNotNull(transferred).close(); checkNotNull(transferred).close()
        assertEquals(1, memory.closes)
    }

    private class RootObservationMemory(private val observe: () -> Unit) : com.sun.jna.Memory(256) {
        var beforeDecode: ((com.sun.jna.Memory) -> Unit)? = null
        var closes = 0
        override fun clear() { observe(); super.clear() }
        override fun read(offset: Long, buffer: ByteArray, index: Int, length: Int) {
            assertEquals(0L, offset)
            assertEquals(0, index)
            assertEquals(256, length)
            beforeDecode?.invoke(this)
            super.read(offset, buffer, index, length)
        }
        override fun close() { closes++; super.close() }
    }

    private class ManifestStatxMemory(private val closeFailure: Throwable? = null) : com.sun.jna.Memory(256) {
        var closes = 0
        override fun close() { closes++; super.close(); closeFailure?.let { throw it } }
    }

    private fun replaceManifestStatxMemory(scratch: LinuxFilesystemSyscalls.StatxIdentityScratch, memory: com.sun.jna.Memory) {
        val field = scratch.javaClass.getDeclaredField("statistics").apply { isAccessible = true }
        (field.get(scratch) as com.sun.jna.Memory).close()
        field.set(scratch, memory)
    }

    private fun initializeManifestStatxScratch(initialize: (LinuxFilesystemSyscalls.StatxIdentityScratch) -> Any?): Any? {
        val scope = Class.forName("decompengine.acp.RuntimePrivateControlScope")
        val companion = scope.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
        val method = companion.javaClass.getDeclaredMethod("withOwnedStatxScratch", Function1::class.java)
        return invokePrivate(companion, method, initialize)
    }

    @Test
    fun `manifest poll scratch initialization guard frees failed admissions and preserves primary failure`() {
        for (primary in listOf<Throwable>(IOException("authored admission failure"), AssertionError("authored constructor failure"))) {
            val handle = scriptedManifestPollHandle(-201)
            var scratch: LinuxFilesystemSyscalls.MountMetadataPollScratch? = null
            val cleanup = IOException("authored scratch cleanup failure")
            val memory = ManifestPollMemory(cleanup)
            var initializations = 0
            val failure = try {
                initializeManifestPollScratch(handle) { owned ->
                    initializations++
                    scratch = owned
                    replaceManifestPollMemory(owned, memory)
                    throw primary
                }
                error("authored admission unexpectedly returned")
            } catch (observed: Throwable) { observed }
            assertTrue(failure === primary)
            assertEquals(1, initializations)
            assertEquals(listOf(cleanup), failure.suppressed.toList())
            assertEquals(1, memory.closes)
            assertFailsWith<IllegalStateException> { checkNotNull(scratch).poll() } // Closed before any native query.
            checkNotNull(scratch).close()
            assertEquals(1, memory.closes)
            assertEquals(-201, handle.whileOpen { it })
        }
    }

    @Test
    fun `manifest poll scratch initialization transfers only on successful admission`() {
        val handle = scriptedManifestPollHandle(-202)
        var scratch: LinuxFilesystemSyscalls.MountMetadataPollScratch? = null
        val memory = ManifestPollMemory()
        val result = initializeManifestPollScratch(handle) { owned ->
            scratch = owned
            replaceManifestPollMemory(owned, memory)
            assertEquals(0, memory.closes)
            "admitted"
        }
        assertEquals("admitted", result)
        assertEquals(0, memory.closes)
        checkNotNull(scratch).close(); checkNotNull(scratch).close()
        assertEquals(1, memory.closes)
        assertEquals(-202, handle.whileOpen { it })
    }

    private fun scriptedManifestPollHandle(fd: Int) = LinuxDescriptor(fd,
        LinuxFileIdentity(LinuxFileKey(0, 0), 0, 0, 0, 1, 1, false, false, false))

    private class ManifestPollMemory(private val closeFailure: Throwable? = null) : com.sun.jna.Memory(8) {
        var closes = 0
        override fun close() { closes++; super.close(); closeFailure?.let { throw it } }
    }

    private fun replaceManifestPollMemory(scratch: LinuxFilesystemSyscalls.MountMetadataPollScratch, memory: com.sun.jna.Memory) {
        val field = scratch.javaClass.getDeclaredField("polled").apply { isAccessible = true }
        (field.get(scratch) as com.sun.jna.Memory).close()
        field.set(scratch, memory)
    }

    private fun initializeManifestPollScratch(
        handle: LinuxDescriptor,
        initialize: (LinuxFilesystemSyscalls.MountMetadataPollScratch) -> Any?,
    ): Any? {
        val scope = Class.forName("decompengine.acp.RuntimePrivateControlScope")
        val companion = scope.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
        val method = companion.javaClass.getDeclaredMethod("withOwnedPollScratch",
            LinuxDescriptor::class.java, Function1::class.java)
        return invokePrivate(companion, method, handle, initialize)
    }

    @Test
    fun `manifest scopes reconcile bounded disjoint churn and retain failed cleanup protection`() {
        withRepositoryTemporaryDirectory("acp-control-concurrency-") { base ->
            val parent = Files.createDirectory(base.resolve("controls"))
            Files.setPosixFilePermissions(parent, OWNER_ONLY)
            val source = Files.writeString(base.resolve("source"), "stable-runtime-content".repeat(8192))
            val limits = AcpRuntimeClosureLimits(256, 1024 * 1024, 8)
            val type = Class.forName("decompengine.acp.PinnedControlDirectory")
            val parentType = Class.forName("decompengine.acp.PinnedSandboxControlTemporaryParent")
            val companion = type.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
            val create = companion.javaClass.getDeclaredMethod("create", AcpRuntimeClosureLimits::class.java, parentType)
            val delete = type.getDeclaredMethod("deleteAndProve")
            val owned = mutableListOf<Any>()
            fun newControl(creationParent: Path = parent): Any = withTemporaryParent(creationParent.toString()) {
                val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                try { requireNotNull(invokePrivate(companion, create, limits, pinned)).also(owned::add) }
                finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
            }
            fun remove(control: Any) { invokePrivate(control, delete); owned.remove(control) }
            val registry = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
                .getDeclaredField("ACTIVE_PRIVATE_CONTROLS").apply { isAccessible = true }.get(null)
            fun openDescriptorCount(): Long = Files.list(Path.of("/proc/self/fd")).use { it.count() }
            val executor = java.util.concurrent.ThreadPoolExecutor(2, 2, 0L, TimeUnit.MILLISECONDS,
                java.util.concurrent.LinkedBlockingQueue())
            executor.prestartAllCoreThreads()
            val expected = calculateAcpRuntimeManifestSha256(source, limits)
            // Include the warmed executor and first native-call initialization; their own resources
            // must not look like a descriptor leak from the controls exercised below.
            val baseline = openDescriptorCount()
            val retiredDuringScope = newControl()
            val reached = java.util.concurrent.CountDownLatch(2)
            val release = java.util.concurrent.CountDownLatch(1)
            val futures = (0..1).map {
                executor.submit<String> {
                    var paused = false
                    calculateAcpRuntimeManifestSha256(source, limits) {
                        if (!paused && !Thread.holdsLock(registry) &&
                            Thread.currentThread().stackTrace.any { it.methodName == "readIdentity" }) {
                            paused = true
                            reached.countDown()
                            assertTrue(release.await(5, TimeUnit.SECONDS), "overlapping manifests were not released")
                        }
                    }
                }
            }
            try {
                assertTrue(reached.await(5, TimeUnit.SECONDS), "both manifests must overlap after admission")
                remove(retiredDuringScope)
                repeat(140) { remove(newControl()) }
                // A retained new LIVE identity must be installed by refresh, then remain protected.
                val persistent = newControl()
                release.countDown()
                futures.forEach { assertEquals(expected, it.get(5, TimeUnit.SECONDS)) }
                remove(persistent)
                assertEquals(baseline, openDescriptorCount())

                val control = newControl()
                val path = invokePrivate(control, type.getDeclaredMethod("getPath")) as Path
                val held = parent.resolve("held-original")
                Files.move(path, held)
                Files.createDirectory(path)
                Files.writeString(path.resolve("replacement"), "keep")
                assertFailsWith<AcpCleanupProofFailure> { invokePrivate(control, delete) }
                assertEquals("keep", Files.readString(path.resolve("replacement")))
                assertFailsWith<IOException> { calculateAcpRuntimeManifestSha256(path, limits) }
                Files.delete(path.resolve("replacement")); Files.delete(path); Files.move(held, path)
                assertFailsWith<AcpCleanupProofFailure> { invokePrivate(control, delete) }
                owned.remove(control)
                assertFalse(Files.exists(path))
                assertEquals(expected, calculateAcpRuntimeManifestSha256(source, limits))
                assertEquals(baseline, openDescriptorCount())

                val scopeType = Class.forName("decompengine.acp.RuntimePrivateControlScope")
                val scopeCompanion = scopeType.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
                val open = scopeCompanion.javaClass.getDeclaredMethod("open", Path::class.java,
                    LinuxFileKey::class.java, Function0::class.java)
                val sourceRoot = Files.createDirectory(base.resolve("leased-root"))
                Files.setPosixFilePermissions(sourceRoot, OWNER_ONLY)
                run {
                    // Exercise the actual fd-owned body, not a replacement observer result.
                    val observerField = scopeType.getDeclaredField("rootObserver").apply { isAccessible = true }
                    val descriptorField = scopeType.getDeclaredField("rootDescriptor").apply { isAccessible = true }
                    val identityField = scopeType.getDeclaredField("rootIdentity").apply { isAccessible = true }
                    val currentRoot = scopeType.getDeclaredMethod("currentRoot", Function0::class.java)
                    val scopeCheckpoint = scopeType.getDeclaredMethod("checkpoint")
                    val boundaryType = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
                    val noCheck = boundaryType.getDeclaredField("NO_SANDBOX_CHECKPOINT").apply { isAccessible = true }.get(null)
                    fun observeCurrent(scope: Any): Any? = synchronized(registry) { invokePrivate(scope, currentRoot, noCheck) }
                    val wrapper = boundaryType.getDeclaredMethod("manifestRootPhysicalLocation", LinuxDescriptor::class.java,
                        LinuxFilesystemSyscalls.StatxIdentityScratch::class.java, List::class.java, Function0::class.java)
                    fun field(scope: Any, name: String): Any? =
                        scopeType.getDeclaredField(name).apply { isAccessible = true }.get(scope)
                    @Suppress("UNCHECKED_CAST")
                    fun observer(scope: Any) = observerField.get(scope) as (Int) -> Any
                    val firstScope = invokePrivate(scopeCompanion, open, sourceRoot, null, {}) as AutoCloseable
                    var secondScope: AutoCloseable? = null
                    var boundAfterScopeClose: (() -> Unit)? = null
                    try {
                        val peerScope = invokePrivate(scopeCompanion, open, sourceRoot, null, {}) as AutoCloseable
                        secondScope = peerScope
                        val retainedObserver = observer(firstScope)
                        assertTrue(retainedObserver !== observer(peerScope), "observer ownership is per scope")
                        val descriptor = descriptorField.get(firstScope) as LinuxDescriptor
                        val scratch = identityField.get(firstScope) as LinuxFilesystemSyscalls.StatxIdentityScratch
                        val statistics = scratch.javaClass.getDeclaredField("statistics").apply { isAccessible = true }
                        (statistics.get(scratch) as com.sun.jna.Memory).close()
                        val order = mutableListOf<String>()
                        var duringQuery: (() -> Unit)? = null
                        val rootStorage = RootObservationMemory {
                            val ownsDescriptor = Thread.holdsLock(descriptor)
                            assertTrue(ownsDescriptor || Thread.holdsLock(registry), "body or scope ownership covers each query")
                            assertTrue(Thread.holdsLock(scratch), "each query retains scratch ownership")
                            order += if (ownsDescriptor) "query" else "tail-query"
                            duringQuery?.invoke()
                        }
                        statistics.set(scratch, rootStorage)
                        // Actual retained-control queries borrow this scope's storage, not a copied validator.
                        run {
                            val firstControl = newControl()
                            var secondControl: Any? = null
                            var thirdControl: Any? = null
                            val controlQueries = mutableListOf<Long>()
                            var changeDecodedControl: ((com.sun.jna.Memory) -> Unit)? = null
                            try {
                                secondControl = newControl()
                                invokePrivate(firstScope, scopeCheckpoint) // Install both original generic admissions.
                                @Suppress("UNCHECKED_CAST")
                                fun retained() = (field(firstScope, "controls") as Map<Any, Any>)
                                val retainedType = Class.forName("decompengine.acp.ManifestControlIdentity")
                                val retainedDescriptor = retainedType.getDeclaredField("descriptor").apply { isAccessible = true }
                                val generic = retainedType.getDeclaredMethod("requireUnchanged")
                                val borrowed = retainedType.getDeclaredMethod("requireUnchanged",
                                    LinuxFilesystemSyscalls.StatxIdentityScratch::class.java)
                                fun inode(control: Any): Long =
                                    (retainedDescriptor.get(retained().getValue(control)) as LinuxDescriptor).identity.key.inode
                                // A scope retains every active registry control, including controls
                                // admitted by an unrelated but concurrent manifest scope.
                                val originalOrder = retained().keys.map(::inode)
                                rootStorage.beforeDecode = { memory ->
                                    if (Thread.currentThread().stackTrace.any {
                                        it.className == retainedType.name && it.methodName == "requireUnchanged"
                                    }) {
                                        assertTrue(Thread.holdsLock(registry), "control queries retain ACTIVE ownership")
                                        assertTrue(Thread.holdsLock(scratch), "control queries borrow the scratch under its lock")
                                        assertFalse(Thread.holdsLock(descriptor), "no new root-descriptor lock wraps control queries")
                                        controlQueries += memory.getLong(0x20)
                                        changeDecodedControl?.invoke(memory)
                                    }
                                }
                                repeat(2) {
                                    controlQueries.clear()
                                    invokePrivate(firstScope, scopeCheckpoint)
                                    assertEquals(originalOrder, controlQueries, "normal pass queries every control once in insertion order")
                                }
                                thirdControl = newControl()
                                controlQueries.clear()
                                invokePrivate(firstScope, scopeCheckpoint)
                                val completeControlOrder = originalOrder + inode(checkNotNull(thirdControl))
                                assertEquals(originalOrder + completeControlOrder, controlQueries,
                                    "reconciliation and normal validation remain two separate observations; new admission stays generic")
                                controlQueries.clear()
                                invokePrivate(firstScope, scopeCheckpoint)
                                assertEquals(completeControlOrder, controlQueries)

                                val identity = retained().getValue(firstControl)
                                val controlDescriptor = retainedDescriptor.get(identity) as LinuxDescriptor
                                fun validateBorrowed(storage: LinuxFilesystemSyscalls.StatxIdentityScratch = scratch) =
                                    synchronized(registry) { invokePrivate(identity, borrowed, storage) }
                                fun validateGeneric() = synchronized(registry) { invokePrivate(identity, generic) }
                                val controlInode = controlDescriptor.identity.key.inode
                                val genericSentinel = IOException("generic route must not borrow scope storage")
                                changeDecodedControl = { throw genericSentinel }
                                controlQueries.clear()
                                validateGeneric()
                                assertEquals(emptyList<Long>(), controlQueries, "the original no-argument route remains generic")
                                val livePath = invokePrivate(firstControl, type.getDeclaredMethod("getPath")) as Path
                                val savedPermissions = Files.getPosixFilePermissions(livePath)
                                Files.setPosixFilePermissions(livePath, savedPermissions + PosixFilePermission.GROUP_READ)
                                try {
                                    val refused = assertFailsWith<IOException> { validateGeneric() }
                                    assertEquals("private directory descriptor identity changed", refused.message)
                                    assertEquals(emptyList<Long>(), controlQueries)
                                } finally { Files.setPosixFilePermissions(livePath, savedPermissions) }
                                changeDecodedControl = null
                                validateGeneric()

                                // Alter real post-statx storage before the actual common predicate consumes it.
                                val mutations: List<(com.sun.jna.Memory) -> Unit> = listOf(
                                    { it.setLong(0x20, it.getLong(0x20) + 1) },
                                    { it.setLong(0x90, it.getLong(0x90) + 1) },
                                    { it.setShort(0x1c, ((it.getShort(0x1c).toInt() and 0xfff) or 0x8000).toShort()) },
                                    { it.setShort(0x1c, ((it.getShort(0x1c).toInt() and 0xfff) or 0xa000).toShort()) },
                                    { it.setInt(0x14, it.getInt(0x14) + 1) },
                                    { it.setInt(0x18, it.getInt(0x18) + 1) },
                                    { it.setShort(0x1c, (it.getShort(0x1c).toInt() xor 0x40).toShort()) },
                                )
                                mutations.forEach { mutation ->
                                    changeDecodedControl = mutation
                                    controlQueries.clear()
                                    val refused = assertFailsWith<IOException> { validateBorrowed() }
                                    assertEquals("private directory descriptor identity changed", refused.message)
                                    assertEquals(listOf(controlInode), controlQueries)
                                    changeDecodedControl = null
                                    controlQueries.clear()
                                    validateBorrowed()
                                    assertEquals(listOf(controlInode), controlQueries,
                                        "next real query resets and decodes current values, never the prior mutation")
                                }
                                val earlier = synchronized(registry) { scratch.identity(controlDescriptor.fd) }
                                Files.setPosixFilePermissions(livePath, savedPermissions + PosixFilePermission.GROUP_READ)
                                try {
                                    val later = synchronized(registry) { scratch.identity(controlDescriptor.fd) }
                                    assertNotEquals(earlier.mode, later.mode)
                                    assertEquals(controlDescriptor.identity.mode, earlier.mode, "earlier decoded identity is detached immutable data")
                                } finally { Files.setPosixFilePermissions(livePath, savedPermissions) }

                                val renamedControl = parent.resolve("retained-query-moved")
                                Files.move(livePath, renamedControl)
                                try {
                                    val sentinel = IOException("borrowed control decode sentinel")
                                    changeDecodedControl = { throw sentinel }
                                    controlQueries.clear()
                                    val observed = assertFailsWith<IOException> { validateBorrowed() }
                                    assertTrue(observed === sentinel, "query failure precedes the independently failing moved-name check")
                                    assertEquals(listOf(controlInode), controlQueries)
                                    changeDecodedControl = null
                                    val moved = assertFailsWith<IOException> { validateBorrowed() }
                                    assertEquals("private control moved during runtime manifest", moved.message)
                                    val movedGeneric = assertFailsWith<IOException> { validateGeneric() }
                                    assertEquals(moved.message, movedGeneric.message)
                                    val closedStorage = LinuxFilesystemSyscalls.StatxIdentityScratch()
                                    val closedMemory = ManifestStatxMemory()
                                    replaceManifestStatxMemory(closedStorage, closedMemory)
                                    closedStorage.close(); closedStorage.close()
                                    controlQueries.clear()
                                    val closed = assertFailsWith<IllegalStateException> { validateBorrowed(closedStorage) }
                                    assertEquals("descriptor identity scratch is closed", closed.message)
                                    assertEquals(emptyList<Long>(), controlQueries)
                                    assertEquals(1, closedMemory.closes)
                                    assertEquals(controlDescriptor.fd, controlDescriptor.whileOpen { it }, "scratch close never closes its borrowed fd")
                                } finally {
                                    changeDecodedControl = null
                                    Files.move(renamedControl, livePath)
                                }
                                validateBorrowed()
                                assertEquals(0, rootStorage.closes, "validation never owns scratch close")
                            } finally {
                                rootStorage.beforeDecode = null
                                thirdControl?.let(::remove)
                                secondControl?.let(::remove)
                                remove(firstControl)
                                invokePrivate(firstScope, scopeCheckpoint) // Retire retained deleted identities before old controls.
                            }
                        }
                        var previous: Any? = null
                        repeat(3) {
                            order.clear()
                            val current = requireNotNull(observeCurrent(firstScope))
                            assertEquals(listOf("query", "query", "tail-query", "tail-query"), order,
                                "two body queries and the unchanged mount/mode short-circuit queries")
                            previous?.let { earlier -> assertEquals(earlier, current); assertTrue(earlier !== current) }
                            previous = current
                            assertTrue(retainedObserver === observer(firstScope), "observations reuse the same callback")
                        }
                        order.clear()
                        val firstLocation = descriptor.whileOpen(retainedObserver)
                        assertEquals(listOf("query", "query"), order)
                        order.clear()
                        val secondLocation = descriptor.whileOpen(retainedObserver)
                        assertEquals(firstLocation, secondLocation)
                        assertTrue(firstLocation !== secondLocation, "immutable observations are never cached")
                        assertEquals(listOf("query", "query"), order)
                        val check: () -> Unit = {
                            assertTrue(Thread.holdsLock(descriptor))
                            order += "check"
                        }
                        order.clear()
                        assertEquals(firstLocation, invokePrivate(null, wrapper, descriptor, scratch,
                            field(firstScope, "mounts"), check))
                        val directOrder = listOf("check", "query", "query")
                        val fallbackOrder = listOf("check", "query") + List(sourceRoot.nameCount) { "check" } + "query"
                        assertTrue(order == directOrder || order == fallbackOrder,
                            "original check/query order, including every strict-walk component check: " + order)
                        order.clear()
                        assertEquals(firstLocation, synchronized(registry) { invokePrivate(firstScope, currentRoot, check) })
                        assertTrue(order == directOrder + listOf("tail-query", "tail-query") ||
                            order == fallbackOrder + listOf("tail-query", "tail-query"), "arbitrary currentRoot checks retain the wrapper route")
                        val cancellation = IOException("root-observer arbitrary cancellation")
                        order.clear()
                        val cancelled = assertFailsWith<IOException> {
                            invokePrivate(null, wrapper, descriptor, scratch, field(firstScope, "mounts"), {
                                assertTrue(Thread.holdsLock(descriptor))
                                order += "cancel"
                                throw cancellation
                            })
                        }
                        assertTrue(cancelled === cancellation)
                        assertEquals(listOf("cancel"), order, "cancellation still precedes the first identity query")

                        // A mutation between the two real scratch observations must be rejected.
                        order.clear()
                        duringQuery = {
                            if (order.size == 2) Files.setPosixFilePermissions(sourceRoot, OWNER_ONLY + PosixFilePermission.GROUP_READ)
                        }
                        try {
                            val changed = assertFailsWith<IOException> { descriptor.whileOpen(retainedObserver) }
                            assertEquals("private-control descriptor changed during inspection", changed.message)
                            assertEquals(listOf("query", "query"), order)
                        } finally {
                            duringQuery = null
                            Files.setPosixFilePermissions(sourceRoot, OWNER_ONLY)
                        }
                        val relocated = base.resolve("callback-relocated-root")
                        Files.move(sourceRoot, relocated)
                        Files.createDirectory(sourceRoot)
                        try {
                            order.clear()
                            val moved = descriptor.whileOpen(retainedObserver)
                            assertEquals(relocated, invokePrivate(moved, moved.javaClass.getDeclaredMethod("getNamespacePath")))
                            assertEquals(listOf("query", "query"), order)
                            order.clear()
                            assertFailsWith<IOException> { observeCurrent(firstScope) }
                            assertEquals(listOf("query", "query", "tail-query", "tail-query"), order)
                        } finally {
                            Files.delete(sourceRoot)
                            Files.move(relocated, sourceRoot)
                        }

                        // Bind one borrowed file check, then execute the real shared observation body.
                        val bindDescriptor = scopeType.getDeclaredMethod("descriptorCheck", LinuxDescriptor::class.java,
                            Path::class.java, Boolean::class.javaPrimitiveType)
                        val originalDescriptorCheck = scopeType.getDeclaredMethod("requireDescriptor", LinuxDescriptor::class.java,
                            Path::class.java, Boolean::class.javaPrimitiveType)
                        @Suppress("UNCHECKED_CAST")
                        fun bind(scope: Any, file: LinuxDescriptor, path: Path): () -> Unit =
                            invokePrivate(scope, bindDescriptor, file, path, false) as () -> Unit
                        @Suppress("UNCHECKED_CAST")
                        fun fileObserver(check: () -> Unit): (Int) -> Any =
                            check.javaClass.getDeclaredField("observer").apply { isAccessible = true }.get(check) as (Int) -> Any
                        val boundPath = Files.writeString(sourceRoot.resolve("bound-file"), "borrowed-content\n".repeat(4096))
                        val peerPath = Files.writeString(sourceRoot.resolve("bound-peer"), "peer-content")
                        val boundControl = newControl()
                        try {
                            invokePrivate(firstScope, scopeCheckpoint) // Admit the control before recording steady-state checks.
                            requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(boundPath)).use { file ->
                                requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(peerPath)).use { peer ->
                                    val borrowedFds = openDescriptorCount()
                                    val queries = mutableListOf<String>()
                                    var duringBoundQuery: ((String) -> Unit)? = null
                                    val previousStorage = statistics.get(scratch) as com.sun.jna.Memory
                                    val observedStorage = RootObservationMemory {
                                        assertTrue(Thread.holdsLock(registry), "bound checks retain ACTIVE ownership")
                                        assertTrue(Thread.holdsLock(scratch), "bound observations retain scratch ownership")
                                        val inRetainedControlCheck = Thread.currentThread().stackTrace.any {
                                            it.className == "decompengine.acp.ManifestControlIdentity" &&
                                                it.methodName == "requireUnchanged"
                                        }
                                        val label = when {
                                            Thread.holdsLock(file) -> "file"
                                            Thread.holdsLock(peer) -> "peer"
                                            inRetainedControlCheck -> "control"
                                            else -> "root"
                                        }
                                        queries += label
                                        duringBoundQuery?.invoke(label)
                                    }
                                    statistics.set(scratch, observedStorage)
                                    try {
                                        val check = bind(firstScope, file, boundPath)
                                        val peerCheck = bind(firstScope, peer, peerPath)
                                        val otherScopeCheck = bind(peerScope, file, boundPath)
                                        val retainedFileObserver = fileObserver(check)
                                        assertEquals(emptyList<String>(), queries, "binding performs no observation")
                                        assertEquals(borrowedFds, openDescriptorCount(), "binding acquires no descriptor")
                                        assertFalse((check as Any) is AutoCloseable, "the check borrows, never owns close")
                                        assertTrue(retainedFileObserver !== fileObserver(peerCheck))
                                        assertTrue(retainedFileObserver !== fileObserver(otherScopeCheck))
                                        val rootQueries = List(4) { "root" }
                                        val retainedControls = synchronized(registry) {
                                            val controls = field(firstScope, "controls") as Map<*, *>
                                            assertTrue(boundControl in controls)
                                            controls.size
                                        }
                                        val checkpointQueries = List(retainedControls) { "control" } + rootQueries
                                        val completeOrder = checkpointQueries + "file" + checkpointQueries
                                        repeat(3) {
                                            queries.clear(); check()
                                            assertEquals(
                                                completeOrder,
                                                queries,
                                                "four root observations bracket the retained-control and file observations in order",
                                            )
                                            assertTrue(retainedFileObserver === fileObserver(check))
                                        }
                                        queries.clear()
                                        invokePrivate(firstScope, originalDescriptorCheck, file, boundPath, false)
                                        assertEquals(
                                            completeOrder,
                                            queries,
                                            "the original entry retains the same four root observations and control/file order",
                                        )
                                        queries.clear(); peerCheck()
                                        assertEquals(checkpointQueries + "peer" + checkpointQueries, queries, "fixed file/path inputs do not cross-pair")
                                        queries.clear()
                                        val firstFileLocation = synchronized(registry) { file.whileOpen(retainedFileObserver) }
                                        assertEquals(listOf("file"), queries)
                                        queries.clear()
                                        val secondFileLocation = synchronized(registry) { file.whileOpen(retainedFileObserver) }
                                        assertEquals(firstFileLocation, secondFileLocation)
                                        assertTrue(firstFileLocation !== secondFileLocation, "each shared body invocation constructs a fresh location")
                                        assertEquals(listOf("file"), queries)

                                        // Both routes drive the existing hash/copy callback cadence, without a replacement query.
                                        val hash = boundaryType.getDeclaredMethod("sha256", LinuxDescriptor::class.java,
                                            java.lang.Long.TYPE, Function0::class.java, RuntimeCopyStatistics::class.java)
                                        queries.clear()
                                        val boundDigest = invokePrivate(null, hash, file, Files.size(boundPath), check, null)
                                        val hashOrder = queries.toList()
                                        queries.clear()
                                        val originalDigest = invokePrivate(null, hash, file, Files.size(boundPath), {
                                            invokePrivate(firstScope, originalDescriptorCheck, file, boundPath, false)
                                            Unit
                                        }, null)
                                        assertEquals(originalDigest, boundDigest)
                                        assertEquals(hashOrder, queries, "all original hash checkpoints still execute")
                                        assertTrue(hashOrder.count { it == "file" } > 1, "the real multi-chunk hash repeats the bound check")

                                        val permissions = Files.getPosixFilePermissions(boundPath)
                                        Files.setPosixFilePermissions(boundPath, permissions + PosixFilePermission.OWNER_EXECUTE)
                                        try {
                                            val changed = assertFailsWith<IOException> { check() }
                                            assertEquals("runtime manifest descriptor changed or crossed a mount", changed.message)
                                        } finally { Files.setPosixFilePermissions(boundPath, permissions) }
                                        val movedFile = sourceRoot.resolve("bound-file-moved")
                                        Files.move(boundPath, movedFile)
                                        Files.writeString(boundPath, "replacement-not-authorized")
                                        try {
                                            val changed = assertFailsWith<IOException> { check() }
                                            assertEquals("runtime manifest descriptor has no authenticated source pathname", changed.message)
                                            val wrongPath = bind(firstScope, peer, boundPath)
                                            assertFailsWith<IOException> { wrongPath() }
                                        } finally {
                                            Files.delete(boundPath); Files.move(movedFile, boundPath)
                                        }
                                        check()

                                        // An actual bound-body failure unwinds the original borrowed descriptor owner.
                                        val primary = IOException("bound descriptor observation refusal")
                                        val failingFile = requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(boundPath))
                                        val failed = try {
                                            failingFile.use { borrowed ->
                                                val failedCheck = bind(firstScope, borrowed, boundPath)
                                                duringBoundQuery = { if (Thread.holdsLock(borrowed)) throw primary }
                                                failedCheck()
                                            }
                                            error("bound observation failure unexpectedly returned")
                                        } catch (failure: Throwable) { failure }
                                        finally { duringBoundQuery = null }
                                        assertTrue(failed === primary)
                                        assertFailsWith<IllegalStateException> { failingFile.whileOpen { it } }
                                        assertEquals(borrowedFds, openDescriptorCount(), "failed bound invocation releases only its original owner")
                                        check()

                                        // Close must wait for the real file-fd observation, not just a mocked result.
                                        val enteredFile = java.util.concurrent.CountDownLatch(1)
                                        val releaseFile = java.util.concurrent.CountDownLatch(1)
                                        val closingThread = AtomicReference<Thread>()
                                        var heldFile = false
                                        duringBoundQuery = { label ->
                                            if (label == "file" && !heldFile) {
                                                heldFile = true
                                                enteredFile.countDown()
                                                assertTrue(releaseFile.await(5, TimeUnit.SECONDS))
                                            }
                                        }
                                        val checkingFile = executor.submit<Unit> { check() }
                                        var closingFile: java.util.concurrent.Future<*>? = null
                                        try {
                                            assertTrue(enteredFile.await(5, TimeUnit.SECONDS))
                                            closingFile = executor.submit { closingThread.set(Thread.currentThread()); file.close() }
                                            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                                            while (closingThread.get()?.state != Thread.State.BLOCKED && !closingFile.isDone && System.nanoTime() < end) {
                                                Thread.onSpinWait()
                                            }
                                            assertEquals(Thread.State.BLOCKED, closingThread.get()?.state)
                                            assertFalse(closingFile.isDone, "borrowed close waits for descriptor ownership")
                                            releaseFile.countDown()
                                            checkingFile.get(5, TimeUnit.SECONDS)
                                            closingFile.get(5, TimeUnit.SECONDS)
                                        } finally {
                                            releaseFile.countDown()
                                            checkingFile.get(5, TimeUnit.SECONDS)
                                            closingFile?.get(5, TimeUnit.SECONDS)
                                            duringBoundQuery = null
                                        }
                                        queries.clear()
                                        assertFailsWith<IllegalStateException> { check() }
                                        assertEquals(checkpointQueries, queries, "original root checkpoint precedes closed FILE refusal, with no file query")
                                        boundAfterScopeClose = check // Test-only retention to verify scope refusal takes precedence.
                                    } finally {
                                        statistics.set(scratch, previousStorage)
                                        observedStorage.close()
                                    }
                                }
                            }
                        } finally {
                            remove(boundControl)
                            Files.deleteIfExists(peerPath); Files.deleteIfExists(boundPath)
                        }

                        // Run the real constructor inside the unchanged scratch admission guard.
                        val constructor = scopeType.declaredConstructors.single { it.parameterCount == 10 }.apply { isAccessible = true }
                        val failedMemory = ManifestStatxMemory()
                        var constructorFailure: Throwable? = null
                        val failedConstruction = try {
                            initializeManifestStatxScratch { owned ->
                                replaceManifestStatxMemory(owned, failedMemory)
                                try {
                                    constructor.newInstance(field(firstScope, "mountEvents"), field(firstScope, "mountPoll"),
                                        owned, emptyList<Any>(), field(firstScope, "controls"), field(firstScope, "generation"),
                                        descriptor, field(firstScope, "root"), null, {})
                                } catch (failure: java.lang.reflect.InvocationTargetException) {
                                    constructorFailure = failure.targetException
                                    throw failure.targetException
                                }
                            }
                            error("invalid constructor mount admission unexpectedly returned")
                        } catch (failure: Throwable) { failure }
                        assertTrue(failedConstruction === constructorFailure)
                        assertTrue(failedConstruction is NoSuchElementException)
                        assertEquals(1, failedMemory.closes)
                        assertTrue(retainedObserver === observer(firstScope))
                        invokePrivate(firstScope, scopeCheckpoint)

                        // Actual checkpoint ownership serializes close until the callback has finished.
                        val enteredQuery = java.util.concurrent.CountDownLatch(1)
                        val releaseQuery = java.util.concurrent.CountDownLatch(1)
                        val closeThread = AtomicReference<Thread>()
                        var blocked = false
                        duringQuery = {
                            if (!blocked) {
                                blocked = true
                                enteredQuery.countDown()
                                assertTrue(releaseQuery.await(5, TimeUnit.SECONDS))
                            }
                        }
                        val observing = executor.submit { invokePrivate(firstScope, scopeCheckpoint) }
                        var closing: java.util.concurrent.Future<*>? = null
                        try {
                            assertTrue(enteredQuery.await(5, TimeUnit.SECONDS))
                            closing = executor.submit { closeThread.set(Thread.currentThread()); firstScope.close() }
                            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                            while (closeThread.get()?.state != Thread.State.BLOCKED && !closing.isDone && System.nanoTime() < deadline) {
                                Thread.onSpinWait()
                            }
                            assertEquals(Thread.State.BLOCKED, closeThread.get()?.state)
                            assertFalse(closing.isDone, "scope close must not release an in-flight observer's owned inputs")
                            releaseQuery.countDown()
                            observing.get(5, TimeUnit.SECONDS)
                            closing.get(5, TimeUnit.SECONDS)
                            assertFailsWith<IOException> { invokePrivate(firstScope, scopeCheckpoint) }
                            assertFailsWith<IllegalStateException> { descriptor.whileOpen(retainedObserver) }
                            val closedScope = assertFailsWith<IOException> { checkNotNull(boundAfterScopeClose).invoke() }
                            assertEquals("runtime manifest scope is closed", closedScope.message)
                            assertEquals(1, rootStorage.closes, "scope close alone releases its reused query storage once")
                            firstScope.close()
                            assertEquals(1, rootStorage.closes)
                        } finally {
                            releaseQuery.countDown()
                            observing.get(5, TimeUnit.SECONDS)
                            closing?.get(5, TimeUnit.SECONDS)
                            duringQuery = null
                        }
                    } finally {
                        try { secondScope?.close() } finally { firstScope.close() }
                    }
                    assertEquals(baseline, openDescriptorCount(), "observer ownership/constructor/close controls release all FDs")
                    val admissionFailure = IOException("root-observer post-constructor admission failure")
                    var reachedAdmission = false
                    val failedAdmission = assertFailsWith<IOException> {
                        invokePrivate(scopeCompanion, open, sourceRoot, null, {
                            if (Thread.currentThread().stackTrace.any { it.methodName == "checkpointLocked" }) {
                                reachedAdmission = true
                                throw admissionFailure
                            }
                        })
                    }
                    assertTrue(reachedAdmission)
                    assertTrue(failedAdmission === admissionFailure)
                    assertEquals(baseline, openDescriptorCount(), "failed admission unwinds callback-owned scratch and descriptors")
                }
                val scopes = mutableListOf<AutoCloseable>()
                try {
                    repeat(128) {
                        scopes += invokePrivate(scopeCompanion, open, sourceRoot, null, {}) as AutoCloseable
                    }
                    val admittedFds = openDescriptorCount()
                    val capacity = assertFailsWith<IOException> {
                        invokePrivate(scopeCompanion, open, sourceRoot, null, {})
                    }
                    assertTrue(capacity.message.orEmpty().contains("ownership limit"))
                    assertEquals(admittedFds, openDescriptorCount(), "scope refusal occurs before FD allocation")
                    assertFailsWith<IOException> { newControl(sourceRoot) }
                    assertEquals(0L, Files.list(sourceRoot).use { it.count() }, "lease denial must precede mkdir")
                } finally { scopes.asReversed().forEach { it.close(); it.close() } }
                assertEquals(baseline, openDescriptorCount(), "all bounded root leases release once")
                val movedRoot = base.resolve("moved-leased-root")
                val movedLease = invokePrivate(scopeCompanion, open, sourceRoot, null, {}) as AutoCloseable
                try {
                    Files.move(sourceRoot, movedRoot)
                    Files.createDirectory(sourceRoot)
                    assertFailsWith<IOException> { newControl() }
                    assertEquals(0L, Files.list(parent).use { it.count() })
                } finally {
                    movedLease.close()
                    Files.delete(sourceRoot)
                    Files.move(movedRoot, sourceRoot)
                }
                assertEquals(baseline, openDescriptorCount(), "failed root authentication does not leak a lease")

                val boundaryType = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
                val observerField = boundaryType.getDeclaredField("privateControlTransactionObserver").apply { isAccessible = true }
                val uuidField = boundaryType.getDeclaredField("privateControlTestUuid").apply { isAccessible = true }
                val checkpoint = scopeType.getDeclaredMethod("checkpoint")
                fun newScope(): AutoCloseable = invokePrivate(scopeCompanion, open, source, null, {}) as AutoCloseable
                val transactionScope = newScope()
                try {
                    for (phase in listOf(PrivateControlTransactionStage.BEFORE_PUBLICATION,
                        PrivateControlTransactionStage.BEFORE_QUARANTINE, PrivateControlTransactionStage.AFTER_UNLINK_PROOF)) {
                        val selected = if (phase == PrivateControlTransactionStage.BEFORE_PUBLICATION) null else newControl()
                        invokePrivate(transactionScope, checkpoint)
                        val atPhase = java.util.concurrent.CountDownLatch(1)
                        val releaseTransaction = java.util.concurrent.CountDownLatch(1)
                        observerField.set(null, { observed: PrivateControlTransactionStage ->
                            if (observed == phase) {
                                assertTrue(Thread.holdsLock(registry))
                                atPhase.countDown()
                                assertTrue(releaseTransaction.await(5, TimeUnit.SECONDS))
                            }
                        })
                        var mutation: java.util.concurrent.Future<Any?>? = null
                        try {
                            mutation = executor.submit<Any?> {
                                if (selected == null) newControl() else { remove(selected); null }
                            }
                            assertTrue(atPhase.await(5, TimeUnit.SECONDS))
                            val peerThread = AtomicReference<Thread>()
                            val peer = executor.submit { peerThread.set(Thread.currentThread()); invokePrivate(transactionScope, checkpoint) }
                            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                            while (peerThread.get()?.state != Thread.State.BLOCKED && !peer.isDone && System.nanoTime() < deadline) {
                                Thread.onSpinWait()
                            }
                            assertEquals(Thread.State.BLOCKED, peerThread.get()?.state, "checkpoint must wait for the incomplete registry transaction")
                            assertFalse(peer.isDone)
                            releaseTransaction.countDown()
                            val published = mutation.get(5, TimeUnit.SECONDS)
                            peer.get(5, TimeUnit.SECONDS)
                            observerField.set(null, null)
                            if (published != null) remove(published)
                        } finally {
                            releaseTransaction.countDown()
                            observerField.set(null, null)
                            mutation?.get(5, TimeUnit.SECONDS)
                        }
                    }
                    // Retaining one addition then failing on the next cannot lose the old snapshot
                    // or leak the first temporary descriptor. A retry must install both records.
                    val one = newControl()
                    val two = newControl()
                    val beforeRefresh = openDescriptorCount()
                    var retains = 0
                    observerField.set(null, { observed: PrivateControlTransactionStage ->
                        if (observed == PrivateControlTransactionStage.BEFORE_MANIFEST_RETAIN && ++retains == 2) {
                            throw IOException("injected retained-descriptor admission failure")
                        }
                    })
                    assertFailsWith<IOException> { invokePrivate(transactionScope, checkpoint) }
                    assertEquals(beforeRefresh, openDescriptorCount(), "failed transactional refresh releases all newly owned FDs")
                    observerField.set(null, null)
                    invokePrivate(transactionScope, checkpoint)
                    remove(one); remove(two)
                    invokePrivate(transactionScope, checkpoint)

                    // Same namespace name never transfers a proved deletion or owner exemption.
                    uuidField.set(null, UUID.randomUUID())
                    val old = newControl()
                    val oldPath = invokePrivate(old, type.getDeclaredMethod("getPath")) as Path
                    invokePrivate(transactionScope, checkpoint)
                    remove(old)
                    val replacement = newControl()
                    assertEquals(oldPath, invokePrivate(replacement, type.getDeclaredMethod("getPath")))
                    assertTrue(old !== replacement)
                    invokePrivate(transactionScope, checkpoint)
                    Files.setPosixFilePermissions(oldPath, OWNER_ONLY + PosixFilePermission.GROUP_READ)
                    assertFailsWith<IOException> { invokePrivate(transactionScope, checkpoint) }
                    Files.setPosixFilePermissions(oldPath, OWNER_ONLY)
                    remove(replacement)
                } finally {
                    observerField.set(null, null)
                    uuidField.set(null, null)
                    transactionScope.close()
                }
                assertEquals(baseline, openDescriptorCount(), "transaction pauses, failed refresh and ABA all release their leases")
                var cancelled = false
                val cancelledScope = invokePrivate(scopeCompanion, open, source, null, {
                    if (cancelled) throw IOException("injected cancellation")
                }) as AutoCloseable
                cancelled = true
                assertFailsWith<IOException> { invokePrivate(cancelledScope, checkpoint) }
                cancelledScope.close()
                assertEquals(baseline, openDescriptorCount(), "cancelled close releases without rechecking cancellation")
                val atCapacity = (0 until 128).map { newControl() }
                try {
                    val fullControlFds = openDescriptorCount()
                    val controlCapacity = assertFailsWith<IOException> { newControl() }
                    assertTrue(controlCapacity.message.orEmpty().contains("ownership limit"))
                    assertEquals(fullControlFds, openDescriptorCount(), "control capacity refusal retains no transferred parent FD")
                    assertEquals(128L, Files.list(parent).use { it.count() })
                } finally { atCapacity.asReversed().forEach(::remove) }
                assertEquals(baseline, openDescriptorCount(), "active control capacity recovers all original descriptors")
            } finally {
                release.countDown()
                executor.shutdownNow()
                assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
                owned.toList().asReversed().forEach { runCatching { remove(it) } }
            }
        }
    }

    @Test
    fun `unproved partial control creation poisons all later authority admission without descriptor leaks`() {
        withRepositoryTemporaryDirectory("acp-control-poison-") { base ->
            val temporary = Files.createDirectory(base.resolve("tmp"))
            val process = ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-XX:-UsePerfData", "-Djava.io.tmpdir=$temporary", "-Djna.tmpdir=$temporary",
                "-cp", System.getProperty("java.class.path"), LinuxBubblewrapBoundaryTest::class.java.name,
                "private-control-poison-probe", base.toString())
                .redirectErrorStream(true).redirectOutput(base.resolve("poison-probe.log").toFile()).start()
            try {
                assertTrue(process.waitFor(15, TimeUnit.SECONDS))
                val output = Files.readString(base.resolve("poison-probe.log"))
                assertEquals(0, process.exitValue(), output)
                assertTrue(output.contains("private-control-poison-probe: unresolved creation retained; all authority denied; descriptors recovered"), output)
            } finally {
                if (process.isAlive) { process.destroyForcibly(); assertTrue(process.waitFor(5, TimeUnit.SECONDS)) }
            }
        }
    }

    private fun runPrivateControlPoisonProbe(base: Path) {
        val parent = Files.createDirectory(base.resolve("controls"))
        Files.setPosixFilePermissions(parent, OWNER_ONLY)
        val source = Files.writeString(base.resolve("source"), "public-runtime")
        val limits = AcpRuntimeClosureLimits(64, 4096, 8)
        calculateAcpRuntimeManifestSha256(source, limits) // warm native ownership before counting
        fun descriptors() = Files.list(Path.of("/proc/self/fd")).use { it.count() }
        val baseline = descriptors()
        val boundaryType = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
        val observer = boundaryType.getDeclaredField("privateControlTransactionObserver").apply { isAccessible = true }
        val type = Class.forName("decompengine.acp.PinnedControlDirectory")
        val parentType = Class.forName("decompengine.acp.PinnedSandboxControlTemporaryParent")
        val companion = type.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
        val create = companion.javaClass.getDeclaredMethod("create", AcpRuntimeClosureLimits::class.java, parentType)
        fun createControl(): Any = withTemporaryParent(parent.toString()) {
            val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
            try { requireNotNull(invokePrivate(companion, create, limits, pinned)) }
            finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
        }
        val admissionControls = (0 until 12).map { createControl() }
        val beforeLowLimit = descriptors()
        val libc = com.sun.jna.NativeLibrary.getInstance(com.sun.jna.Platform.C_LIBRARY_NAME)
        com.sun.jna.Memory(16).use { originalLimit ->
            assertEquals(0, libc.getFunction("getrlimit").invokeInt(arrayOf(7, originalLimit)))
            com.sun.jna.Memory(16).use { limited ->
                limited.setLong(0, beforeLowLimit + 6)
                limited.setLong(8, originalLimit.getLong(8))
                assertEquals(0, libc.getFunction("setrlimit").invokeInt(arrayOf(7, limited)))
                try {
                    assertFailsWith<IOException> { calculateAcpRuntimeManifestSha256(source, limits) }
                } finally {
                    assertEquals(0, libc.getFunction("setrlimit").invokeInt(arrayOf(7, originalLimit)))
                }
            }
        }
        assertEquals(beforeLowLimit, descriptors(), "partial scope admission under low RLIMIT releases every opened FD")
        admissionControls.forEach { invokePrivate(it, type.getDeclaredMethod("deleteAndProve")) }
        assertEquals(baseline, descriptors())
        calculateAcpRuntimeManifestSha256(source, limits)
        observer.set(null, { phase: PrivateControlTransactionStage ->
            if (phase == PrivateControlTransactionStage.CREATED_UNPINNED) throw IOException("injected pre-pin failure")
        })
        assertFailsWith<AcpCleanupProofFailure> { createControl() }
        observer.set(null, null)
        assertEquals(baseline, descriptors())
        assertEquals(1L, Files.list(parent).use { it.count() }, "unproved entry must remain in place")
        assertFailsWith<IOException> { calculateAcpRuntimeManifestSha256(source, limits) }
        assertFailsWith<IOException> { requireAcpPrivateControlsUnexposed(source, false) }
        requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(source)).use {
            assertFailsWith<IOException> { requireAcpPrivateControlDescriptorUnexposed(it) }
        }
        assertFailsWith<IOException> { createControl() }
        assertEquals(1L, Files.list(parent).use { it.count() }, "poison prevents subsequent mkdir")
        assertEquals(baseline, descriptors())
        println("private-control-poison-probe: unresolved creation retained; all authority denied; descriptors recovered")
    }

    @Test
    fun `configured temporary parent pins private controls and exact fd probe beside a disjoint workspace`() {
        PROBE_RESULT.getOrNull()?.let { fixture ->
            assertTrue(fixture.startsWith(repositoryRoot()))
        }
        withRepositoryTemporaryDirectory("acp-private-control-parent-") { base ->
            val parentAncestor = Files.createDirectory(base.resolve("control-root"))
            val parent = Files.createDirectory(parentAncestor.resolve("control-parent"))
            Files.setPosixFilePermissions(parent, OWNER_ONLY)
            val workspace = Files.createDirectory(base.resolve("workspace"))
            val replacementParent = Files.createDirectory(workspace.resolve("control-parent"))
            withTemporaryParent(parent.toString()) {
                val pinnedTemporaryParent = requireNotNull(
                    invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()),
                )
                try {
                    val temporaryParentType = Class.forName("decompengine.acp.PinnedSandboxControlTemporaryParent")
                    val validated = invokePrivate(
                        pinnedTemporaryParent,
                        temporaryParentType.getDeclaredMethod("getPath"),
                    ) as Path
                    assertEquals(parent, validated)
                    val probeMethod = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
                        .getDeclaredMethod(
                            "probeEnvironmentFdOpener",
                            Path::class.java,
                            temporaryParentType,
                            Function0::class.java,
                        )
                    val type = Class.forName("decompengine.acp.PinnedControlDirectory")
                    val companion = type.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
                    val createMethod = companion.javaClass.getDeclaredMethod(
                        "create",
                        AcpRuntimeClosureLimits::class.java,
                        temporaryParentType,
                    )
                    val runtimeClosureLimits = AcpRuntimeClosureLimits(32, 1024, 4)
                    val movedAncestor = base.resolve("control-root-pinned")
                    try {
                        Files.move(parentAncestor, movedAncestor)
                        Files.createSymbolicLink(parentAncestor, workspace)
                        assertFailsWith<IOException> {
                            invokePrivate(null, probeMethod, BASH, pinnedTemporaryParent, {})
                        }
                        assertFailsWith<IOException> {
                            invokePrivate(companion, createMethod, runtimeClosureLimits, pinnedTemporaryParent)
                        }
                        assertTrue(Files.list(replacementParent).use { it.findAny().isEmpty })
                        assertTrue(Files.list(movedAncestor.resolve("control-parent")).use { it.findAny().isEmpty })
                    } finally {
                        Files.deleteIfExists(parentAncestor)
                        if (Files.exists(movedAncestor, LinkOption.NOFOLLOW_LINKS)) {
                            Files.move(movedAncestor, parentAncestor)
                        }
                    }
                    invokePrivate(null, probeMethod, BASH, pinnedTemporaryParent, {})
                    assertTrue(Files.list(parent).use { it.findAny().isEmpty })
                    val control = invokePrivate(
                        companion,
                        createMethod,
                        runtimeClosureLimits,
                        pinnedTemporaryParent,
                    )!!
                    val controlPath = invokePrivate(control, type.getDeclaredMethod("getPath")) as Path
                    try {
                        assertEquals(parent, controlPath.parent)
                        assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(controlPath))
                        LinuxFilesystemSyscalls.openRoot(parent).use { pinnedParent ->
                            LinuxFilesystemSyscalls.openRoot(controlPath).use { pinnedChild ->
                                assertEquals(pinnedParent.identity.mountId, pinnedChild.identity.mountId)
                                assertEquals(
                                    (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toInt(),
                                    pinnedChild.identity.uid,
                                )
                            }
                        }
                        invokePrivate(control, type.getDeclaredMethod("requireCurrent"))
                        val mountSourceGuard = type.getDeclaredMethod("requireMountSourceUnexposed", Path::class.java, Function0::class.java)
                        listOf(base, parent, controlPath, controlPath.resolve("child")).forEach { exposed ->
                            assertFailsWith<IOException> { invokePrivate(control, mountSourceGuard, exposed, {}) }
                        }
                        Files.writeString(controlPath.resolve("cleanup-marker"), "private-control-canary")
                        assertEquals(setOf(replacementParent), Files.list(workspace).use { it.toList().toSet() })
                        assertEquals(setOf(controlPath), Files.list(parent).use { it.toList().toSet() })
                    } finally {
                        invokePrivate(control, type.getDeclaredMethod("deleteAndProve"))
                    }
                    assertTrue(Files.list(parent).use { it.findAny().isEmpty })
                } finally {
                    invokePrivate(pinnedTemporaryParent, AutoCloseable::class.java.getMethod("close"))
                }
            }
            // Default Linux compatibility can be checked without creating any additional host-/tmp files.
            withTemporaryParent("/tmp") {
                val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                try {
                    assertEquals(
                        Path.of("/tmp"),
                        invokePrivate(
                            pinned,
                            Class.forName("decompengine.acp.PinnedSandboxControlTemporaryParent")
                                .getDeclaredMethod("getPath"),
                        ),
                    )
                } finally {
                    invokePrivate(pinned, AutoCloseable::class.java.getMethod("close"))
                }
            }
        }
    }

    @Test
    fun `temporary parent rejects missing relative noncanonical file and symlink paths before host probes`() {
        var failedSetupBase: Path? = null
        assertFailsWith<IOException> {
            withRepositoryTemporaryDirectory("acp-setup-failure-") { partial ->
                failedSetupBase = partial
                assertTrue(partial.startsWith(repositoryRoot()))
                Files.createDirectory(partial.resolve("partial-setup"))
                throw IOException("injected setup failure")
            }
        }
        assertFalse(Files.exists(requireNotNull(failedSetupBase)))

        withRepositoryTemporaryDirectory("acp-invalid-control-parent-") { base ->
            val parent = Files.createDirectory(base.resolve("real"))
            val file = Files.writeString(base.resolve("file"), "not a directory")
            val link = Files.createSymbolicLink(base.resolve("link"), parent)
            val nested = Files.createDirectory(parent.resolve("nested"))
            listOf(null, "", "relative", "\u0000", base.resolve("missing").toString(), file.toString(),
                link.toString(), link.resolve("nested").toString(), nested.resolve("..").toString()).forEach { value ->
                withTemporaryParent(value) {
                    val failure = assertFailsWith<IOException> {
                        LinuxBubblewrapBoundary.prepare(
                            syntheticConfiguration(Path.of("/definitely-absent/decomp-bwrap"), "0".repeat(64)),
                        )
                    }
                    assertTrue(failure.message.orEmpty().contains("temporary parent"), value.orEmpty())
                    assertTrue(Files.list(nested).use { it.findAny().isEmpty })
                }
            }
        }
    }

    @Test
    fun `repository-local workspace anchor hides controls while host mount sources remain rejected`() {
        requireLiveHost()
        withRepositoryTemporaryDirectory("acp-repository-local-anchor-") { workspace ->
            val controlParent = Files.createDirectory(workspace.resolve("private-tmp"))
            withTemporaryParent(controlParent.toString()) {
                val controlsBefore = controlDirectories()
                val boundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
                try {
                    val controlPath = (controlDirectories() - controlsBefore).single()
                    assertTrue(controlPath.startsWith(workspace))

                    val request = AgentExecutionRequest(
                        objective = "verify sandbox-only workspace anchors",
                        workspaceRoots = listOf(AgentWorkspaceRoot("repository", workspace)),
                        accessPolicy = AgentAccessPolicy(emptyList()),
                    )
                    val filesystemWithoutGrants = AcpFilesystemBroker.open(
                        request,
                        AcpFilesystemLimits(),
                        AcpFilesystemAuditRecorder(),
                    )
                    try {
                        assertEquals(null, filesystemWithoutGrants.capability)
                        val broker = boundary.openTerminalBroker(
                            request,
                            AgentCancellation.NONE,
                            configuredPolicy = null,
                            agentEnvironment = emptyMap(),
                            audit = AcpTerminalAuditRecorder(),
                        )
                        try {
                            assertFalse(broker.capability)
                        } finally {
                            broker.close()
                        }
                    } finally {
                        filesystemWithoutGrants.close()
                    }

                    val controlCanary = controlPath.resolve("callback-canary.txt").also {
                        Files.writeString(it, "private")
                    }
                    val callbackPath = AgentWorkspacePath(
                        "repository",
                        "private-tmp/${controlPath.fileName}/callback-canary.txt",
                    )
                    val callbackRule = AgentPathRule(
                        AgentWorkspacePath("repository", "private-tmp"),
                        setOf(AgentOperation.READ_FILE),
                        recursive = true,
                    )
                    val callbackRequest = AgentExecutionRequest(
                        objective = "reject callback access to private controls",
                        workspaceRoots = request.workspaceRoots,
                        accessPolicy = AgentAccessPolicy(listOf(callbackRule)),
                    )
                    assertTrue(callbackRequest.accessPolicy.allows(callbackPath, AgentOperation.READ_FILE))
                    assertFailsWith<IOException> {
                        AcpFilesystemBroker.open(callbackRequest, AcpFilesystemLimits(), AcpFilesystemAuditRecorder())
                    }
                    val failure = assertFailsWith<IOException> {
                        boundary.openTerminalBroker(
                            callbackRequest,
                            AgentCancellation.NONE,
                            configuredPolicy = null,
                            agentEnvironment = emptyMap(),
                            audit = AcpTerminalAuditRecorder(),
                        )
                    }
                    assertTrue(failure.message.orEmpty().contains("filesystem callback authority"))

                    val hostFile = workspace.resolve("host-only.txt").also {
                        Files.writeString(it, "must stay hidden")
                    }
                    launchAndAwait(
                        boundary,
                        listOf("visibility", workspace.toString(), hostFile.toString()),
                        emptyDirectories = listOf(workspace),
                    )
                    launchAndAwait(
                        boundary,
                        listOf("visibility", workspace.toString(), controlPath.toString()),
                        emptyDirectories = listOf(workspace),
                    )
                    assertTrue(Files.exists(controlCanary))
                    val successfulLaunches = boundary.evidence(null).launches.size

                    val controlMount = AcpSandboxReadOnlyMount(
                        controlPath,
                        Path.of("/acp-private-control"),
                        "0".repeat(64),
                    )
                    val mountFailure = assertFailsWith<IOException> {
                        val launch = probeLaunch(listOf("netns"))
                        boundary.launch(launch.copy(readOnlyMounts = launch.readOnlyMounts + controlMount), true) {}
                    }
                    assertTrue(mountFailure.message.orEmpty().contains("private control directory"))

                    val controlStaging = AcpWorkflowStagingRoot.createReadOnly("privateControl", controlPath)
                    try {
                        val stagingFailure = assertFailsWith<IOException> {
                            boundary.launch(
                                probeLaunch(listOf("netns")).copy(
                                    stagingRoots = listOf(
                                        AcpSandboxRootGrant(controlStaging, AcpSandboxRootMode.READ_ONLY),
                                    ),
                                ),
                                true,
                            ) {}
                        }
                        assertTrue(stagingFailure.message.orEmpty().contains("private control directory"))
                    } finally {
                        Files.deleteIfExists(controlStaging.path)
                    }
                    assertEquals(successfulLaunches, boundary.evidence(null).launches.size)
                } finally {
                    boundary.close()
                }
            }
        }
    }

    @Test
    fun `private controls reject native bind aliases and late callback exposure without denying disjoint grants`() {
        withRepositoryTemporaryDirectory("acp-private-bind-") { base ->
            val temporary = Files.createDirectory(base.resolve("tmp"))
            val java = Path.of(System.getProperty("java.home"), "bin", "java")
            val process = ProcessBuilder(
                "unshare", "--user", "--map-root-user", "--mount", "--fork", "--",
                java.toString(), "-XX:-UsePerfData", "-Djava.io.tmpdir=$temporary", "-Djna.tmpdir=$temporary",
                "-cp", System.getProperty("java.class.path"),
                LinuxBubblewrapBoundaryTest::class.java.name, "private-control-bind-probe", base.toString(),
            ).redirectErrorStream(true).redirectOutput(base.resolve("native-probe.log").toFile()).start()
            try {
                assertTrue(process.waitFor(45, TimeUnit.SECONDS), "private-control bind probe timed out")
                val output = Files.readString(base.resolve("native-probe.log"))
                assertEquals(0, process.exitValue(), output)
                assertTrue(output.contains("private-control-bind-probe: all native controls passed"), output)
                output.lineSequence().filter { it.startsWith("private-control-bind-probe:") }.forEach(::println)
            } finally {
                if (process.isAlive) {
                    process.destroyForcibly()
                    assertTrue(process.waitFor(5, TimeUnit.SECONDS))
                }
            }
            val policy = ProcessBuilder(
                java.toString(), "-XX:-UsePerfData", "-Djava.io.tmpdir=$temporary", "-Djna.tmpdir=$temporary",
                "-cp", System.getProperty("java.class.path"),
                LinuxBubblewrapBoundaryTest::class.java.name, "statx-policy-probe", base.toString(),
            ).redirectErrorStream(true).redirectOutput(base.resolve("statx-policy-probe.log").toFile()).start()
            try {
                assertTrue(policy.waitFor(15, TimeUnit.SECONDS), "statx policy probe timed out")
                val output = Files.readString(base.resolve("statx-policy-probe.log"))
                assertEquals(0, policy.exitValue(), output)
                assertTrue(output.contains("statx-policy-probe: nativeEperm=1 fallbackIdentityCases=4 invalidFdRefused=true"), output)
                output.lineSequence().filter { it.startsWith("statx-policy-probe:") }.forEach(::println)
            } finally {
                if (policy.isAlive) {
                    policy.destroyForcibly()
                    assertTrue(policy.waitFor(5, TimeUnit.SECONDS))
                }
            }
        }
    }

    @Test
    fun `pre-execution scopes restart after unrelated mount churn and refuse churn that reaches the closure`() {
        withRepositoryTemporaryDirectory("acp-mount-churn-") { base ->
            val temporary = Files.createDirectory(base.resolve("tmp"))
            // A private user+mount namespace makes the probe's own mount(2) calls real kernel events
            // on the JVM's /proc/self/mountinfo without touching the host table. The probe's own temporary
            // root follows ChildJvm's options, so it wins.
            val process = ProcessBuilder(
                "unshare", "--user", "--map-root-user", "--mount", "--fork", "--",
                *ChildJvm.command().toTypedArray(), "-Djava.io.tmpdir=$temporary", "-Djna.tmpdir=$temporary",
                "-cp", System.getProperty("java.class.path"),
                LinuxBubblewrapBoundaryTest::class.java.name, "host-mount-churn-restart-probe", base.toString(),
            ).redirectErrorStream(true).redirectOutput(base.resolve("mount-churn-probe.log").toFile()).start()
            try {
                assertTrue(process.waitFor(45, TimeUnit.SECONDS), "host mount churn probe timed out")
                val output = Files.readString(base.resolve("mount-churn-probe.log"))
                assertEquals(0, process.exitValue(), output)
                assertTrue(output.contains("host-mount-churn-restart-probe: all controls passed"), output)
                output.lineSequence().filter { it.startsWith("host-mount-churn-restart-probe:") }.forEach(::println)
            } finally {
                if (process.isAlive) {
                    process.destroyForcibly()
                    assertTrue(process.waitFor(5, TimeUnit.SECONDS))
                }
            }
        }
    }

    private fun runHostMountChurnRestartProbe(base: Path) {
        val libc = com.sun.jna.NativeLibrary.getInstance("c")
        fun mount(source: String?, target: Path, type: String?, flags: Long, data: String?) {
            val result = libc.getFunction("mount").invokeInt(arrayOf(
                source, target.toString(), type, com.sun.jna.NativeLong(flags), data,
            ))
            assertEquals(0, result, "mount $target failed: errno=${com.sun.jna.Native.getLastError()}")
        }
        fun unmount(target: Path) {
            val result = libc.getFunction("umount2").invokeInt(arrayOf<Any?>(target.toString(), 0))
            assertEquals(0, result, "umount $target failed: errno=${com.sun.jna.Native.getLastError()}")
        }
        mount(null, Path.of("/"), null, 0x4000L or 0x40000L, null) // MS_REC | MS_PRIVATE
        val runtime = Files.createDirectories(base.resolve("runtime/sub")).parent
        Files.writeString(runtime.resolve("a"), "alpha-runtime-content")
        Files.writeString(runtime.resolve("sub/b"), "beta-runtime-content")
        val unrelated = Files.createDirectory(base.resolve("unrelated"))
        val limits = AcpRuntimeClosureLimits(64, 1024 * 1024, 8)
        val refusal = "host mounts changed during runtime manifest"
        val expected = calculateAcpRuntimeManifestSha256(runtime, limits) {}
        fun scopeFrames(): List<StackTraceElement> = Thread.currentThread().stackTrace
            .filter { it.className.startsWith("decompengine.acp.RuntimePrivateControlScope") }
        // The scope invokes its checkpoint callback immediately before polling its own event latch.
        fun inCheckpoint(admitted: Boolean): Boolean = scopeFrames().let { frames ->
            frames.any { it.methodName == "checkpointLocked" } &&
                frames.none { it.className == "decompengine.acp.RuntimePrivateControlScope\$Companion" } == admitted
        }
        // Add and remove a mount on a disjoint path within one window: the observed hosted shape.
        fun churnUnrelated() {
            mount("tmpfs", unrelated, "tmpfs", 0, "size=64k,mode=700")
            unmount(unrelated)
        }
        fun witnesses(failure: Throwable): List<AcpMountEventWitness> = failure.suppressed.flatMap { suppressed ->
            if (suppressed is AcpMountEventWitness) listOf(suppressed)
            else if (suppressed.message == refusal) suppressed.suppressed.filterIsInstance<AcpMountEventWitness>()
            else emptyList()
        }
        fun requireEventWitness(witness: AcpMountEventWitness, stage: String) {
            assertTrue(witness.diagnosticRecord.startsWith(
                "mount-event-v1 phase=CHECKPOINT generation=NOT_EVALUATED outcome=EVENT "), witness.diagnosticRecord)
            assertTrue(requireNotNull(witness.admissionRecord).startsWith("mount-admission-v1 stage=$stage "))
        }
        val provisioning = AcpSetupRestartPermit { AutoCloseable {} }
        fun manifest(restart: AcpSetupRestartPermit?, check: () -> Unit): String =
            buildRuntimeManifest(runtime, limits, emptySet(), cancellationCheck = check, restart = restart).manifestSha256

        // Unrelated churn while hashing, and while admitting the scope, restarts once and succeeds.
        for ((admitted, stage) in listOf(true to "ADMITTED", false to "CONSTRUCTING")) {
            var churns = 0
            val before = AcpHostMountChurnRestarts.total()
            assertEquals(expected, manifest(provisioning) {
                if (churns == 0 && inCheckpoint(admitted)) { churns++; churnUnrelated() }
            })
            assertEquals(1, churns)
            assertEquals(before + 1, AcpHostMountChurnRestarts.total())
            requireEventWitness(AcpHostMountChurnRestarts.retained().last(), stage)
        }
        println("host-mount-churn-restart-probe: unrelatedChurnRestarted=2 recordedWitnesses=2")

        // Without a permit, or after the owner revoked it, the first refusal is final.
        val recorded = AcpHostMountChurnRestarts.total()
        var consulted = 0
        for (restart in listOf(null, AcpSetupRestartPermit { consulted++; null })) {
            var churns = 0
            val strict = assertFailsWith<IOException> {
                manifest(restart) { if (churns == 0 && inCheckpoint(true)) { churns++; churnUnrelated() } }
            }
            assertEquals(refusal, strict.message)
            assertEquals(1, churns)
            assertEquals(1, witnesses(strict).size)
            requireEventWitness(witnesses(strict).single(), "ADMITTED")
        }
        assertEquals(1, consulted)
        assertEquals(recorded, AcpHostMountChurnRestarts.total())
        println("host-mount-churn-restart-probe: strictAndRevokedRefusalsFinal=2 permitConsulted=1")

        // Churn in every attempt exhausts the bound and keeps every discarded witness.
        var persistentChurns = 0
        val persistent = assertFailsWith<IOException> {
            manifest(provisioning) { if (inCheckpoint(true)) { persistentChurns++; churnUnrelated() } }
        }
        assertEquals(refusal, persistent.message)
        assertEquals(3, persistentChurns)
        assertEquals(2, persistent.suppressed.count { it.message == refusal })
        assertEquals(3, witnesses(persistent).size)
        witnesses(persistent).forEach { requireEventWitness(it, "ADMITTED") }
        assertEquals(recorded, AcpHostMountChurnRestarts.total())
        println("host-mount-churn-restart-probe: persistentChurnAttempts=3 retainedWitnesses=3")

        // A mount that reaches the closure is refused by the fresh attempt's own strict checks.
        val covered = runtime.resolve("sub")
        var coveringMounts = 0
        try {
            val reached = assertFailsWith<IOException> {
                manifest(provisioning) {
                    if (coveringMounts == 0 && inCheckpoint(true)) {
                        coveringMounts++
                        mount("tmpfs", covered, "tmpfs", 0, "size=64k,mode=700")
                    }
                }
            }
            assertEquals("sandbox runtime closure crosses a mount boundary", reached.message)
            assertEquals(1, coveringMounts)
            // Only the discarded attempt's refusal: the closure refusal itself was never restarted.
            assertEquals(1, reached.suppressed.size)
            assertEquals(1, reached.suppressed.count { it.message == refusal })
            requireEventWitness(witnesses(reached).single(), "ADMITTED")
            assertEquals(recorded, AcpHostMountChurnRestarts.total())
        } finally {
            if (coveringMounts > 0) unmount(covered)
        }
        assertEquals(expected, calculateAcpRuntimeManifestSha256(runtime, limits) {})
        println("host-mount-churn-restart-probe: closureMountRefusedAfterRestart=true")

        // A transient mount that changes the names a refused attempt walked never reaches the result.
        var walkAdmissions = 0
        val walkedEntries = IntArray(3)
        var decoyMounted = false
        var decoyRemoved = false
        assertEquals(expected, manifest(provisioning) {
            val frames = scopeFrames()
            if (inCheckpoint(false)) walkAdmissions++
            // The walk's Stream.peek callback is the manifest's only checkpoint reached through java.util.stream.
            if (frames.isEmpty() && Thread.currentThread().stackTrace.any { it.className.startsWith("java.util.stream.") }) {
                walkedEntries[minOf(walkAdmissions, 2)]++
                if (walkAdmissions == 1 && !decoyMounted) {
                    decoyMounted = true
                    mount("tmpfs", covered, "tmpfs", 0, "size=64k,mode=700")
                    Files.writeString(covered.resolve("decoy-x"), "decoy")
                    Files.writeString(covered.resolve("decoy-y"), "decoy")
                }
            } else if (decoyMounted && !decoyRemoved && inCheckpoint(true)) {
                decoyRemoved = true
                unmount(covered)
            }
        })
        assertTrue(decoyMounted && decoyRemoved)
        assertEquals(2, walkAdmissions)
        assertEquals(5, walkedEntries[1], "the refused attempt walked the transient decoy names")
        assertEquals(4, walkedEntries[2], "the fresh attempt walked only the original names")
        println("host-mount-churn-restart-probe: transientCoverDiscarded=true refusedWalk=5 freshWalk=4")

        val controls = Files.createDirectory(base.resolve("controls"))
        Files.setPosixFilePermissions(controls, OWNER_ONLY)
        val type = Class.forName("decompengine.acp.PinnedControlDirectory")
        val parentType = Class.forName("decompengine.acp.PinnedSandboxControlTemporaryParent")
        val companion = type.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
        val create = companion.javaClass.getDeclaredMethod("create", AcpRuntimeClosureLimits::class.java, parentType)
        fun newControl(): Any = withTemporaryParent(controls.toString()) {
            val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
            try { requireNotNull(invokePrivate(companion, create, limits, pinned)) }
            finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
        }
        fun deleteControl(control: Any) { invokePrivate(control, type.getDeclaredMethod("deleteAndProve")) }
        // Another thread's control admission polls every published scope's own event descriptor.
        fun concurrentAdmission(): Result<Any> {
            var outcome: Result<Any>? = null
            val admission = Thread { outcome = runCatching { newControl() } }
            admission.start()
            admission.join(20_000)
            assertFalse(admission.isAlive, "concurrent control admission did not finish")
            return requireNotNull(outcome)
        }
        val boundaryKt = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
        val registry = boundaryKt.getDeclaredField("ACTIVE_PRIVATE_CONTROLS").apply { isAccessible = true }.get(null)
        val scopes = boundaryKt.getDeclaredField("ACTIVE_MANIFEST_SCOPES").apply { isAccessible = true }.get(null) as Set<*>
        val observer = boundaryKt.getDeclaredField("privateControlTransactionObserver").apply { isAccessible = true }

        // A concurrent admission that latches the scope before its final poll fails the attempt itself.
        var preFinalAdmissions = 0
        var preFinalChurned = false
        var preFinal: Result<Any>? = null
        val beforePreFinal = AcpHostMountChurnRestarts.total()
        assertEquals(expected, manifest(provisioning) {
            if (inCheckpoint(false)) preFinalAdmissions++
            if (!preFinalChurned && preFinalAdmissions == 1 && scopeFrames().isEmpty() &&
                Thread.currentThread().stackTrace.any { it.methodName == "buildRuntimeManifestOwned" }) {
                preFinalChurned = true
                churnUnrelated()
                preFinal = concurrentAdmission()
            }
        })
        assertEquals(refusal, requireNotNull(preFinal).exceptionOrNull()?.message)
        assertEquals(2, preFinalAdmissions, "the latched attempt must be discarded, not returned")
        assertEquals(beforePreFinal + 1, AcpHostMountChurnRestarts.total())

        // An event after the last walk checkpoint, during finish's table comparison, meets the final locked poll.
        var finishAdmissions = 0
        var finishChurned = false
        val beforeFinish = AcpHostMountChurnRestarts.total()
        assertEquals(expected, manifest(provisioning) {
            if (inCheckpoint(false)) finishAdmissions++
            if (!finishChurned && scopeFrames().any { it.methodName == "finish" } &&
                scopeFrames().none { it.methodName == "checkpointLocked" }) {
                finishChurned = true
                churnUnrelated()
            }
        })
        assertTrue(finishChurned)
        assertEquals(2, finishAdmissions, "the final poll must refuse an event seen only at finish")
        assertEquals(beforeFinish + 1, AcpHostMountChurnRestarts.total())

        // After the final poll the scope is detached atomically: a later event cannot latch it.
        var detachedChecks = 0
        var postFinal: Result<Any>? = null
        var latchedAfterDetach: Any? = null
        val owner = Thread.currentThread()
        val beforePostFinal = AcpHostMountChurnRestarts.total()
        observer.set(null, { stage: PrivateControlTransactionStage ->
            if (stage == PrivateControlTransactionStage.AFTER_MANIFEST_DETACH && Thread.currentThread() === owner &&
                postFinal == null) {
                churnUnrelated()
                postFinal = concurrentAdmission()
                latchedAfterDetach = synchronized(registry) {
                    scopes.map { scope ->
                        val check = scope!!.javaClass.getDeclaredField("mountEventCheck").apply { isAccessible = true }.get(scope)
                        check.javaClass.getDeclaredField("mountChanged").apply { isAccessible = true }.get(check)
                    }
                }
            }
        })
        try {
            assertEquals(expected, manifest(provisioning) { if (inCheckpoint(false)) detachedChecks++ })
        } finally {
            observer.set(null, null)
        }
        val admitted = requireNotNull(postFinal).getOrThrow()
        assertEquals(listOf<Any?>(false), latchedAfterDetach)
        assertEquals(1, detachedChecks)
        assertEquals(beforePostFinal, AcpHostMountChurnRestarts.total())
        deleteControl(admitted)
        println("host-mount-churn-restart-probe: preFinalAdmissionDiscarded=true postDetachAdmissionDisjoint=true")

        // A refused snapshot copy proves its container deletion before the fresh copy begins.
        val control = newControl()
        val controlPath = invokePrivate(control, type.getDeclaredMethod("getPath")) as Path
        val stagingSignature = arrayOf(Path::class.java, AcpRuntimeClosureLimits::class.java, type,
            Function0::class.java, RuntimeCopyStatistics::class.java, AcpSetupRestartPermit::class.java)
        fun copying() = inCheckpoint(true) && Thread.currentThread().stackTrace.any { it.methodName == "copyRuntimeNode" }
        var retained: Path? = null
        try {
            var copyChurns = 0
            var refusedContainers = -1
            val before = AcpHostMountChurnRestarts.total()
            val snapshot = requireNotNull(invokeBoundaryPrivate("stagePrivateRuntimeSnapshot", stagingSignature,
                runtime, limits, control, {
                    if (copyChurns == 0 && copying()) {
                        copyChurns++
                        churnUnrelated()
                    } else if (copyChurns == 1 && refusedContainers < 0 && scopeFrames().isEmpty()) {
                        refusedContainers = Files.list(controlPath).use { it.count() }.toInt()
                    }
                }, null, provisioning))
            assertEquals(1, copyChurns)
            assertEquals(0, refusedContainers, "the refused container must be deleted before the restart")
            assertEquals(before + 1, AcpHostMountChurnRestarts.total())
            assertEquals(1L, Files.list(controlPath).use { it.count() })
            val copied = invokePrivate(snapshot, snapshot.javaClass.getDeclaredMethod("getSource")) as Path
            assertEquals("alpha-runtime-content", Files.readString(copied.resolve("a")))
            assertEquals("beta-runtime-content", Files.readString(copied.resolve("sub/b")))
            val container = requireNotNull(invokePrivate(snapshot, snapshot.javaClass.getDeclaredMethod("getContainer")))
            invokePrivate(container, container.javaClass.getDeclaredMethod("deleteAndProve"))
            println("host-mount-churn-restart-probe: snapshotRestartedFromProvedCleanState=true")

            // An unproved deletion of the refused container is final: no second copy begins.
            var copyAdmissions = 0
            val unproved = assertFailsWith<AcpCleanupProofFailure> {
                invokeBoundaryPrivate("stagePrivateRuntimeSnapshot", stagingSignature, runtime, limits, control, {
                    if (inCheckpoint(false)) copyAdmissions++
                    val destination = Files.list(controlPath).use { it.toList() }.singleOrNull()?.resolve("root")
                    if (retained == null && copying() && destination != null && Files.isDirectory(destination)) {
                        // Covering the refused attempt's own copy root makes its deletion unprovable.
                        mount("tmpfs", destination, "tmpfs", 0, "size=64k,mode=700")
                        retained = destination
                    }
                }, null, provisioning)
            }
            assertEquals(1, copyAdmissions)
            assertTrue(unproved.suppressed.any { it.message == refusal }, unproved.toString())
            assertEquals(before + 1, AcpHostMountChurnRestarts.total())
            println("host-mount-churn-restart-probe: unprovedSnapshotCleanupFinal=true")
        } finally {
            retained?.let(::unmount)
            deleteControl(control)
        }
        println("host-mount-churn-restart-probe: all controls passed")
    }

    private fun runStatxPolicyProbe(base: Path) {
        val (auditArchitecture, statxNumber) = when (System.getProperty("os.arch")) {
            "amd64", "x86_64" -> 0xc000003e.toInt() to 332
            "aarch64" -> 0xc00000b7.toInt() to 291
            else -> error("statx seccomp probe requires a supported 64-bit Linux architecture")
        }
        val directory = Files.createDirectory(base.resolve("statx-policy"))
        val file = Files.writeString(directory.resolve("regular"), "descriptor-policy-canary")
        val unlinked = Files.writeString(directory.resolve("unlinked"), "unlinked-policy-canary")
        val link = Files.createSymbolicLink(directory.resolve("link"), file.fileName)
        val descriptors = listOf(directory, file, unlinked, link).map {
            requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(it))
        }
        try {
            Files.delete(unlinked)
            val legacyMethod = LinuxFilesystemSyscalls::class.java.getDeclaredMethod(
                "descriptorProcIdentity", Int::class.javaPrimitiveType,
            )
            val before = descriptors.map { invokePrivate(LinuxFilesystemSyscalls, legacyMethod, it.fd) }
            val libc = com.sun.jna.NativeLibrary.getInstance(com.sun.jna.Platform.C_LIBRARY_NAME)
            // An irreversible filter belongs only to this separate JVM's current thread. Authenticate
            // the architecture, return EPERM only for statx, and allow every other syscall.
            com.sun.jna.Memory(7 * 8L).use { filters ->
                fun instruction(index: Int, code: Int, yes: Int = 0, no: Int = 0, value: Int) {
                    val offset = index * 8L
                    filters.setShort(offset, code.toShort())
                    filters.setByte(offset + 2, yes.toByte())
                    filters.setByte(offset + 3, no.toByte())
                    filters.setInt(offset + 4, value)
                }
                instruction(0, 0x20, value = 4) // LD seccomp_data.arch
                instruction(1, 0x15, yes = 1, value = auditArchitecture)
                instruction(2, 0x06, value = 0x80000000.toInt()) // KILL_PROCESS on a foreign ABI
                instruction(3, 0x20, value = 0) // LD seccomp_data.nr
                instruction(4, 0x15, no = 1, value = statxNumber)
                instruction(5, 0x06, value = 0x00050001) // ERRNO | EPERM
                instruction(6, 0x06, value = 0x7fff0000) // ALLOW
                com.sun.jna.Memory(16).use { program ->
                    program.clear()
                    program.setShort(0, 7)
                    program.setPointer(8, filters)
                    val prctl = libc.getFunction("prctl")
                    assertEquals(0, prctl.invokeInt(arrayOf(38, com.sun.jna.NativeLong(1),
                        com.sun.jna.NativeLong(0), com.sun.jna.NativeLong(0), com.sun.jna.NativeLong(0))),
                        "PR_SET_NO_NEW_PRIVS failed: errno=${com.sun.jna.Native.getLastError()}")
                    assertEquals(0, prctl.invokeInt(arrayOf(22, com.sun.jna.NativeLong(2), program,
                        com.sun.jna.NativeLong(0), com.sun.jna.NativeLong(0))),
                        "PR_SET_SECCOMP failed: errno=${com.sun.jna.Native.getLastError()}")
                }
            }
            com.sun.jna.Memory(256).use { statistics ->
                val result = libc.getFunction("statx").invokeInt(arrayOf(descriptors[0].fd, "", 0x1100, 0x17ff, statistics))
                val errno = com.sun.jna.Native.getLastError()
                assertEquals(-1, result, "the real seccomp policy must deny statx")
                assertEquals(1, errno)
            }
            descriptors.forEachIndexed { index, descriptor ->
                assertEquals(before[index], invokePrivate(LinuxFilesystemSyscalls, legacyMethod, descriptor.fd))
                assertEquals(before[index], LinuxFilesystemSyscalls.identity(descriptor.fd))
            }
            assertFailsWith<IOException> { LinuxFilesystemSyscalls.identity(-1) }
            assertEquals("descriptor-policy-canary", Files.readString(file))
            println("statx-policy-probe: nativeEperm=1 fallbackIdentityCases=4 invalidFdRefused=true")
        } finally {
            descriptors.asReversed().forEach { it.close() }
        }
    }

    private data class ProbeFdSnapshot(
        val entries: Map<Int, String>,
        val collectorTargetFds: List<Int>,
        val truncated: Boolean,
        val scan: String,
    )

    /** Metadata only; proc-fd-directory targets do not establish collector ownership. */
    private fun probeFdSnapshot(): ProbeFdSnapshot {
        val entries = sortedMapOf<Int, String>()
        val collectorTargets = mutableListOf<Int>()
        var truncated = false
        var scan = "observed"
        fun unknown(failure: Throwable): String = when (failure) {
            is java.nio.file.NoSuchFileException -> "vanished"
            is java.nio.file.AccessDeniedException -> "denied"
            else -> "other"
        }
        try {
            val root = Path.of("/proc/self/fd")
            val collectorTarget = root.toRealPath()
            Files.list(root).use { paths ->
                val iterator = paths.iterator()
                var visited = 0
                while (visited < 128 && iterator.hasNext()) {
                    val path = iterator.next()
                    visited++
                    val fd = path.fileName.toString().toIntOrNull()
                    if (fd == null) { scan = "unknown-name"; continue }
                    entries[fd] = try {
                        val target = Files.readSymbolicLink(path)
                        val text = target.toString()
                        if (target == collectorTarget) {
                            collectorTargets += fd
                            "kind=collector-target ownership=UNATTRIBUTED identity=unknown"
                        } else if (text.length > 4096) {
                            "unknown=oversized-target"
                        } else {
                            val first = Files.readAttributes(path, "unix:dev,ino,mode")
                            val secondTarget = Files.readSymbolicLink(path)
                            val second = Files.readAttributes(path, "unix:dev,ino,mode")
                            if (target != secondTarget || first != second) {
                                "unknown=changed-during-snapshot"
                            } else {
                                val device = (first["dev"] as? Number)?.toLong()
                                val inode = (first["ino"] as? Number)?.toLong()
                                val mode = (first["mode"] as? Number)?.toInt()
                                val kind = when {
                                    text.startsWith("anon_inode:") -> "anon_inode"
                                    text.startsWith("socket:[") -> "socket"
                                    text.startsWith("pipe:[") -> "pipe"
                                    mode == null -> "unknown"
                                    mode and 0xf000 == 0x8000 -> "regular"
                                    mode and 0xf000 == 0x4000 -> "directory"
                                    else -> "other"
                                }
                                val hash = MessageDigest.getInstance("SHA-256")
                                    .digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
                                "kind=$kind dev=$device ino=$inode mode=$mode targetSha256=$hash"
                            }
                        }
                    } catch (failure: Exception) { "unknown=" + unknown(failure) }
                }
                truncated = iterator.hasNext()
            }
        } catch (failure: Exception) { scan = "unknown-" + unknown(failure) }
        return ProbeFdSnapshot(entries, collectorTargets.sorted(), truncated, scan)
    }

    private fun probeFdDelta(before: ProbeFdSnapshot, after: ProbeFdSnapshot): String {
        // ASCII-only metadata. Bound rendering before append; retain deltas before full snapshots.
        val output = StringBuilder(16 * 1024)
        var clipped = false
        fun row(value: String) {
            if (output.length + value.length + 1 <= 16 * 1024 - 64) output.append(value).append('\n')
            else clipped = true
        }
        row("fdSnapshots metadataOnly=true maxEntries=128 unknownIsNotClosed=true countsAndSnapshotsAreSeparateObservations=true")
        row("before scan=${before.scan} truncated=${before.truncated} collectorTargetFdsUNATTRIBUTED=${before.collectorTargetFds}")
        row("after scan=${after.scan} truncated=${after.truncated} collectorTargetFdsUNATTRIBUTED=${after.collectorTargetFds}")
        (before.entries.keys + after.entries.keys).sorted().forEach { fd ->
            val old = before.entries[fd]
            val current = after.entries[fd]
            if (old != current) {
                val oldState = old ?: "not-observed"
                val newState = current ?: "not-observed"
                row("delta fd=$fd before=$oldState after=$newState")
            }
        }
        before.entries.forEach { (fd, value) -> row("before fd=$fd $value") }
        after.entries.forEach { (fd, value) -> row("after fd=$fd $value") }
        output.append("fdDiagnosticRenderTruncated=$clipped")
        return output.toString()
    }

    private fun runPrivateControlBindProbe(base: Path) {
        fun command(vararg argv: String) {
            val process = ProcessBuilder(*argv).redirectErrorStream(true).start()
            process.outputStream.use {
                process.errorStream.use {
                    process.inputStream.use { input ->
                        assertTrue(process.waitFor(5, TimeUnit.SECONDS))
                        assertEquals(0, process.exitValue(), input.readNBytes(4096).toString(Charsets.UTF_8))
                    }
                }
            }
        }
        command("mount", "--make-rprivate", "/")
        val parent = Files.createDirectory(base.resolve("controls"))
        val workspace = Files.createDirectory(base.resolve("workspace"))
        fun openDescriptorCount() = Files.list(Path.of("/proc/self/fd")).use { it.count() }
        fun descriptorTargets(): Map<String, String> = Files.list(Path.of("/proc/self/fd")).use { entries ->
            entries.map { path -> path.fileName.toString() to
                runCatching { Files.readSymbolicLink(path).toString() }.getOrDefault("unavailable")
            }.toList().toMap()
        }
        val identityType = LinuxFilesystemSyscalls::class.java
        val legacyIdentity = identityType.getDeclaredMethod("descriptorProcIdentity", Int::class.javaPrimitiveType)
        val statxIdentity = identityType.getDeclaredMethod("descriptorStatxIdentity", Int::class.javaPrimitiveType)
        var identityParityCases = 0
        var nativeStatxCases = 0
        fun identityParity(fd: Int) {
            val legacy = invokePrivate(LinuxFilesystemSyscalls, legacyIdentity, fd)
            val native = invokePrivate(LinuxFilesystemSyscalls, statxIdentity, fd)
            assertEquals(legacy, LinuxFilesystemSyscalls.identity(fd))
            val beforeOwnedTargets = descriptorTargets()
            val beforeOwnedInitialization = openDescriptorCount()
            val repeatedQueryBaseline = LinuxFilesystemSyscalls.StatxIdentityScratch().use { scratch ->
                // Initialize the actual owned/native call site before counting lease-owned descriptors.
                assertEquals(legacy, scratch.identity(fd))
                val baseline = openDescriptorCount()
                repeat(3) { assertEquals(legacy, scratch.identity(fd)) }
                baseline
            }
            assertEquals(repeatedQueryBaseline, openDescriptorCount(),
                "repeated owned queries and scratch close retain no additional descriptors")
            val initializedTargets = descriptorTargets().filter { (fd, target) -> beforeOwnedTargets[fd] != target }
                .entries.take(16).joinToString { (fd, target) -> "$fd:${target.take(256)}" }
            println("private-control-bind-probe: ownedIdentityInitializationDelta=${repeatedQueryBaseline - beforeOwnedInitialization} newTargets=[$initializedTargets]")
            if (native != null) {
                assertEquals(legacy, native)
                nativeStatxCases++
            }
            identityParityCases++
        }
        val identityFile = Files.writeString(workspace.resolve("identity-file"), "identity-parity")
        val identityLink = Files.createSymbolicLink(workspace.resolve("identity-link"), identityFile.fileName)
        val identityFifo = workspace.resolve("identity-fifo")
        command("mkfifo", identityFifo.toString())
        for (path in listOf(identityFile, workspace, identityLink, identityFifo, Path.of("/proc/self/mountinfo"))) {
            requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(path)).use { descriptor ->
                descriptor.whileOpen(::identityParity)
            }
        }
        val unlinked = Files.writeString(workspace.resolve("identity-unlinked"), "unlinked-parity")
        requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(unlinked)).use { descriptor ->
            Files.delete(unlinked)
            descriptor.whileOpen(::identityParity)
        }
        LinuxFilesystemSyscalls.openRoot(workspace).use { directory ->
            try {
                LinuxFilesystemSyscalls.createTemporaryAt(directory.fd).use { temporary -> temporary.whileOpen(::identityParity) }
            } catch (failure: LinuxSyscallException) {
                if (failure.errno !in setOf(21, 22, 95)) throw failure
                println("private-control-bind-probe: O_TMPFILE identity parity unsupported errno=${failure.errno}")
            }
        }
        val nativeLibrary = com.sun.jna.NativeLibrary.getInstance(com.sun.jna.Platform.C_LIBRARY_NAME)
        com.sun.jna.Memory(8).use { pipes ->
            assertEquals(0, nativeLibrary.getFunction("pipe2").invokeInt(arrayOf(pipes, 0x80000)))
            try {
                identityParity(pipes.getInt(0))
                identityParity(pipes.getInt(4))
            } finally {
                assertEquals(0, nativeLibrary.getFunction("close").invokeInt(arrayOf(pipes.getInt(0))))
                assertEquals(0, nativeLibrary.getFunction("close").invokeInt(arrayOf(pipes.getInt(4))))
            }
        }
        val decodeIdentity = identityType.getDeclaredMethod("decodeDescriptorStatxIdentity", com.sun.jna.Memory::class.java)
        com.sun.jna.Memory(256).use { incomplete ->
            incomplete.clear()
            incomplete.setInt(0, 0x11f) // Complete basic identity with MNT_ID explicitly missing.
            assertEquals(null, invokePrivate(LinuxFilesystemSyscalls, decodeIdentity, incomplete))
            incomplete.setInt(0, 0x111f)
            assertFailsWith<IOException> { invokePrivate(LinuxFilesystemSyscalls, decodeIdentity, incomplete) }
        }
        val invalidIdentity = assertFailsWith<IOException> { LinuxFilesystemSyscalls.identity(-1) }
        if (nativeStatxCases > 0) assertEquals(9, (invalidIdentity as LinuxSyscallException).errno)
        val statxQuery = identityType.getDeclaredMethod("descriptorStatxQueryOrNull", Function0::class.java)
        val retryQuery = identityType.getDeclaredMethod("retryOnInterrupted", String::class.java, Function0::class.java)
        fun failedStatxQuery(errno: Int) = invokePrivate(LinuxFilesystemSyscalls, statxQuery, {
            invokePrivate(LinuxFilesystemSyscalls, retryQuery, "statx errno dispatch regression", {
                com.sun.jna.Native.setLastError(errno)
                -1L
            })
        })
        for (errno in listOf(1, 38, 95)) assertEquals(null, failedStatxQuery(errno))
        for (errno in listOf(5, 9, 13)) {
            val genuine = assertFailsWith<LinuxSyscallException> { failedStatxQuery(errno) }
            assertEquals(errno, genuine.errno)
        }
        println("private-control-bind-probe: identityParityCases=$identityParityCases nativeStatxCases=$nativeStatxCases missingMaskFallback=true invalidFdRefused=true")
        println("private-control-bind-probe: syntheticErrnoFallbackCases=3 syntheticRealErrorsPropagated=3 actualRetryHelperExercised=true")
        val type = Class.forName("decompengine.acp.PinnedControlDirectory")
        val parentType = Class.forName("decompengine.acp.PinnedSandboxControlTemporaryParent")
        val companion = type.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
        val create = companion.javaClass.getDeclaredMethod("create", AcpRuntimeClosureLimits::class.java, parentType)
        val guard = type.getDeclaredMethod("requireMountSourceUnexposed", Path::class.java, Function0::class.java)
        val controls = mutableListOf<Any>()
        val mounts = mutableListOf<Path>()
        var verifiedScaleDigest: String? = null
        fun newControl(cleanupLimits: AcpRuntimeClosureLimits = AcpRuntimeClosureLimits(64, 4096, 8),
            creationParent: Path = parent): Any = withTemporaryParent(creationParent.toString()) {
            val pinnedParent = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
            try {
                requireNotNull(invokePrivate(companion, create, cleanupLimits, pinnedParent))
                    .also(controls::add)
            } finally {
                invokePrivate(pinnedParent, AutoCloseable::class.java.getMethod("close"))
            }
        }
        fun controlPath(control: Any): Path = invokePrivate(control, type.getDeclaredMethod("getPath")) as Path
        fun alias(source: Path, name: String): Path {
            val destination = base.resolve(name)
            if (Files.isDirectory(source)) Files.createDirectory(destination) else Files.writeString(destination, "placeholder")
            command("mount", "--bind", source.toString(), destination.toString())
            mounts.add(destination)
            return destination
        }
        fun request(root: Path, relative: String) = AgentExecutionRequest(
            objective = "native private-control canary",
            workspaceRoots = listOf(AgentWorkspaceRoot("workspace", root)),
            accessPolicy = AgentAccessPolicy(listOf(AgentPathRule(AgentWorkspacePath("workspace", relative),
                setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE, AgentOperation.CREATE_FILE)))),
        )
        fun denied(action: () -> Unit) {
            try { action(); error("private-control authority unexpectedly succeeded") }
            catch (_: AgentExecutionException) { }
            catch (_: IOException) { }
            catch (_: AcpExpectedError) { }
        }
        var probeFailure: Throwable? = null
        try {
            val scopeType = Class.forName("decompengine.acp.RuntimePrivateControlScope")
            val scopeCompanion = scopeType.getDeclaredField("Companion").apply { isAccessible = true }.get(null)
            val openScope = scopeCompanion.javaClass.getDeclaredMethod("open", Path::class.java,
                LinuxFileKey::class.java, Function0::class.java)
            for (crossFilesystem in listOf(false, true)) {
                val suffix = if (crossFilesystem) "cross-filesystem" else "same-filesystem"
                val physicalParent = Files.createDirectory(base.resolve("lease-parent-$suffix"))
                if (crossFilesystem) {
                    command("mount", "-t", "tmpfs", "-o", "size=1m,mode=700", "tmpfs", physicalParent.toString())
                    mounts.add(physicalParent)
                }
                Files.setPosixFilePermissions(physicalParent, OWNER_ONLY)
                val sourceRoot = Files.createDirectory(base.resolve("lease-source-$suffix"))
                val nested = alias(physicalParent, "lease-source-$suffix/descendant")
                val beforeLease = openDescriptorCount()
                val lease = invokePrivate(scopeCompanion, openScope, sourceRoot, null, {}) as AutoCloseable
                try {
                    assertFailsWith<IOException> { newControl(creationParent = physicalParent) }
                    assertFailsWith<IOException> { newControl(creationParent = nested) }
                    assertEquals(0L, Files.list(physicalParent).use { it.count() }, "nested alias registration denial precedes mkdir")
                } finally { lease.close() }
                assertEquals(beforeLease, openDescriptorCount())
                val existing = newControl(creationParent = physicalParent)
                try {
                    assertFailsWith<IOException> { invokePrivate(scopeCompanion, openScope, sourceRoot, null, {}) }
                    assertFailsWith<IOException> { calculateAcpRuntimeManifestSha256(sourceRoot, AcpRuntimeClosureLimits(64, 4096, 8)) }
                    assertEquals(beforeLease + 2, openDescriptorCount(), "failed reverse-order scope admission releases all owned descriptors")
                } finally {
                    invokePrivate(existing, type.getDeclaredMethod("deleteAndProve"))
                    controls.remove(existing)
                }
                assertEquals(beforeLease, openDescriptorCount())
                val disjointSource = Files.writeString(workspace.resolve("cross-mount-refresh-$suffix"), "stable-disjoint-content")
                val disjointLease = invokePrivate(scopeCompanion, openScope, disjointSource, null, {}) as AutoCloseable
                try {
                    requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(disjointSource)).use { boundDescriptor ->
                        val bindCheck = scopeType.getDeclaredMethod("descriptorCheck", LinuxDescriptor::class.java,
                            Path::class.java, Boolean::class.javaPrimitiveType)
                        @Suppress("UNCHECKED_CAST")
                        val boundCheck = invokePrivate(disjointLease, bindCheck, boundDescriptor, disjointSource, false) as () -> Unit
                        val boundObserver = boundCheck.javaClass.getDeclaredField("observer").apply { isAccessible = true }
                        val sameObserver = boundObserver.get(boundCheck)
                        boundCheck()
                        assertTrue(scopeType.getDeclaredField("fast").apply { isAccessible = true }.getBoolean(disjointLease),
                            "the real disjoint lease begins on the fast route before registry addition")
                        val addition = newControl(creationParent = nested)
                        try {
                            requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(disjointSource)).use { descriptor ->
                                invokePrivate(disjointLease, scopeType.getDeclaredMethod("requireDescriptor", LinuxDescriptor::class.java,
                                    Path::class.java, Boolean::class.javaPrimitiveType), descriptor, disjointSource, false)
                            }
                            if (!crossFilesystem) {
                                assertFalse(scopeType.getDeclaredField("fast").apply { isAccessible = true }.getBoolean(disjointLease),
                                    "a persistent same-filesystem control through another mount must disable namespace fast translation")
                            }
                            assertTrue(calculateAcpRuntimeManifestSha256(disjointSource, AcpRuntimeClosureLimits(64, 4096, 8)).matches(Regex("[0-9a-f]{64}")))
                            boundCheck()
                            assertTrue(sameObserver === boundObserver.get(boundCheck), "registry refresh does not replace the bound callback")
                            if (!crossFilesystem) assertFalse(scopeType.getDeclaredField("fast").apply { isAccessible = true }.getBoolean(disjointLease),
                                "the same bound check follows actual fast-to-fallback registry reconciliation")
                        } finally {
                            invokePrivate(addition, type.getDeclaredMethod("deleteAndProve"))
                            controls.remove(addition)
                            try {
                                boundCheck()
                                assertTrue(scopeType.getDeclaredField("fast").apply { isAccessible = true }.getBoolean(disjointLease),
                                    "proved deletion returns the same bound check to the current fast route")
                                assertTrue(sameObserver === boundObserver.get(boundCheck))
                            } finally {
                                disjointLease.close()
                            }
                        }
                    }
                } finally { disjointLease.close() }
                assertEquals(beforeLease, openDescriptorCount())
            }
            println("private-control-bind-probe: nestedSameAndCrossFilesystemLeasesDenyBothAdmissionOrders=true persistentCrossMountRefreshPassed=true")
            val first = newControl()
            val firstPath = controlPath(first)
            val privateChild = Files.createDirectory(firstPath.resolve("private-child"))
            val canary = Files.writeString(privateChild.resolve("canary.txt"), "controller-secret-canary")
            val rootAlias = alias(firstPath, "alias-root")
            val ancestorAlias = alias(parent, "alias-ancestor")
            val childAlias = alias(privateChild, "alias-child")
            val fileAlias = alias(canary, "alias-file")
            val beforeNestedAdmission = openDescriptorCount()
            val beforeNestedDescriptors = probeFdSnapshot()
            for (temporaryParent in listOf(firstPath, privateChild, rootAlias, childAlias)) {
                val beforeEntries = Files.list(firstPath).use { it.map { entry -> entry.fileName.toString() }.toList().toSet() }
                withTemporaryParent(temporaryParent.toString()) {
                    val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                    try {
                        val rejected = assertFailsWith<IOException> {
                            invokePrivate(companion, create, AcpRuntimeClosureLimits(64, 4096, 8), pinned)
                        }
                        assertTrue(rejected.message.orEmpty().contains("private control directory"), rejected.toString())
                    } finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
                }
                assertEquals(beforeEntries, Files.list(firstPath).use { it.map { entry -> entry.fileName.toString() }.toList().toSet() })
                assertEquals("controller-secret-canary", Files.readString(canary))
            }
            val mountedPrivateParent = Files.createDirectory(firstPath.resolve("mounted-control-parent"))
            command("mount", "-t", "tmpfs", "-o", "size=1048576,nr_inodes=32", "tmpfs", mountedPrivateParent.toString())
            try {
                withTemporaryParent(mountedPrivateParent.toString()) {
                    val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                    try {
                        val rejected = assertFailsWith<IOException> {
                            invokePrivate(companion, create, AcpRuntimeClosureLimits(64, 4096, 8), pinned)
                        }
                        assertTrue(rejected.message.orEmpty().contains("private control directory"), rejected.toString())
                    } finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
                }
                assertTrue(Files.list(mountedPrivateParent).use { it.findAny().isEmpty })
            } finally {
                command("umount", mountedPrivateParent.toString())
                Files.delete(mountedPrivateParent)
            }
            val afterNestedAdmission = openDescriptorCount()
            val afterNestedDescriptors = probeFdSnapshot()
            assertEquals(beforeNestedAdmission, afterNestedAdmission,
                "rejected nested controls must release parent descriptors" +
                    if (beforeNestedAdmission != afterNestedAdmission) "\n" +
                        probeFdDelta(beforeNestedDescriptors, afterNestedDescriptors) else "")
            val cleanupOuter = newControl()
            val cleanupInner = newControl()
            val cleanupOuterPath = controlPath(cleanupOuter)
            val cleanupInnerPath = controlPath(cleanupInner)
            val movedInner = cleanupOuterPath.resolve("relocated-active-control")
            Files.writeString(cleanupInnerPath.resolve("canary.txt"), "still-active-inner-control")
            Files.move(cleanupInnerPath, movedInner)
            try {
                // Exercise the bounded walker directly as well as outer admission: it must refuse an
                // actual selected active-control inode before quarantine, chmod or destructive descent.
                LinuxFilesystemSyscalls.openRoot(cleanupOuterPath).use { outer ->
                    val selectedFailure = assertFailsWith<IOException> {
                        deletePrivateTreeContents(outer, AcpRuntimeClosureLimits(64, 4096, 8))
                    }
                    assertTrue(selectedFailure.message.orEmpty().contains("another active private control"), selectedFailure.toString())
                }
                assertFailsWith<AcpCleanupProofFailure> { invokePrivate(cleanupOuter, type.getDeclaredMethod("deleteAndProve")) }
                assertEquals("still-active-inner-control", Files.readString(movedInner.resolve("canary.txt")))
                assertEquals(setOf("relocated-active-control"), Files.list(cleanupOuterPath).use {
                    it.map { entry -> entry.fileName.toString() }.toList().toSet()
                })
            } finally { Files.move(movedInner, cleanupInnerPath) }
            // A proved remediation does not erase the earlier unverified cleanup disposition.
            assertFailsWith<AcpCleanupProofFailure> { invokePrivate(cleanupOuter, type.getDeclaredMethod("deleteAndProve")) }
            assertFalse(Files.exists(cleanupOuterPath))
            controls.remove(cleanupOuter)
            invokePrivate(cleanupInner, type.getDeclaredMethod("deleteAndProve"))
            controls.remove(cleanupInner)
            assertFalse(Files.exists(cleanupInnerPath))
            assertEquals(beforeNestedAdmission, openDescriptorCount())
            println("private-control-bind-probe: nestedControlParentsRefused=5 relocatedLiveInnerPreserved=true exactRemediationProved=true")
            for (source in listOf(rootAlias, ancestorAlias, childAlias, fileAlias)) {
                denied { invokePrivate(first, guard, source, {}) }
                denied { calculateAcpRuntimeManifestSha256(source, AcpRuntimeClosureLimits(64, 4096, 8)) }
            }
            for ((root, relative) in listOf(rootAlias to "private-child/canary.txt",
                    ancestorAlias to "${firstPath.fileName}/private-child/canary.txt", childAlias to "canary.txt")) {
                denied { AcpFilesystemBroker.open(request(root, relative), AcpFilesystemLimits(), AcpFilesystemAuditRecorder()).close() }
            }
            denied { AcpFilesystemBroker.open(request(base, "alias-file"), AcpFilesystemLimits(), AcpFilesystemAuditRecorder()).close() }
            denied { requireAcpPrivateControlsUnexposed(ancestorAlias.resolve("${firstPath.fileName}/missing/new.txt"), false) }
            val ordinary = Files.writeString(parent.resolve("ordinary.txt"), "ordinary")
            AcpFilesystemBroker.open(request(ancestorAlias, "ordinary.txt"), AcpFilesystemLimits(), AcpFilesystemAuditRecorder()).use { broker ->
                assertEquals("ordinary", runBlocking { broker.readTextFile("disjoint", ancestorAlias.resolve("ordinary.txt").toString(), null, null) }.content)
                runBlocking { broker.writeTextFile("disjoint", ancestorAlias.resolve("ordinary.txt").toString(), "ordinary-updated") }
            }
            assertEquals("ordinary-updated", Files.readString(ordinary))
            val beforeAuthorityCancellation = openDescriptorCount()
            for (rootCheckpoint in listOf(true, false)) {
                var observed = false
                val cancelled = request(ancestorAlias, "ordinary.txt").let { original -> AgentExecutionRequest(
                    objective = original.objective,
                    workspaceRoots = original.workspaceRoots,
                    accessPolicy = original.accessPolicy,
                    cancellation = AgentCancellation {
                        val frames = Thread.currentThread().stackTrace.filter {
                            it.className == "decompengine.acp.AcpFilesystemBroker\$Companion"
                        }
                        val atRoot = frames.any { it.methodName.startsWith("openRoot") }
                        val selected = if (rootCheckpoint) atRoot else !atRoot && frames.any { it.methodName.startsWith("open") }
                        if (selected) observed = true
                        selected
                    },
                ) }
                val cancellation = assertFailsWith<RequestedAcpCancellation> {
                    AcpFilesystemBroker.open(cancelled, AcpFilesystemLimits(), AcpFilesystemAuditRecorder()).close()
                }
                assertTrue(observed)
                assertEquals("filesystem authority opening", cancellation.phase)
                assertEquals(beforeAuthorityCancellation, openDescriptorCount(), "cancelled admission must close every root descriptor")
            }
            println("private-control-bind-probe: cancelledRootAndRuleAdmissionPreserved=true admissionDescriptorsReleased=true")
            val late = Files.createDirectory(workspace.resolve("late"))
            Files.writeString(late.resolve("canary.txt"), "ordinary-before-bind")
            val audit = AcpFilesystemAuditRecorder()
            AcpFilesystemBroker.open(request(workspace, "late/canary.txt"), AcpFilesystemLimits(), audit).use { broker ->
                val second = newControl()
                val secondPath = controlPath(second)
                val secondCanary = Files.writeString(secondPath.resolve("canary.txt"), "second-controller-secret")
                command("mount", "--bind", secondPath.toString(), late.toString())
                mounts.add(late)
                denied { runBlocking { broker.readTextFile("late", late.resolve("canary.txt").toString(), null, null) } }
                denied { runBlocking { broker.writeTextFile("late", late.resolve("canary.txt").toString(), "must-not-land") } }
                assertEquals("second-controller-secret", Files.readString(secondCanary))
                assertEquals(setOf("canary.txt"), Files.list(secondPath).use { it.map { it.fileName.toString() }.toList().toSet() })
                assertEquals(2, audit.snapshot().size)
                assertTrue(audit.snapshot().none { it.outcome == AcpFilesystemAuditOutcome.ALLOWED })
            }
            // An already-open broker must also protect controls created later on its own mount.
            val future = Files.createDirectory(workspace.resolve("future-controls"))
            val futureRequest = AgentExecutionRequest(
                objective = "deny a later control without a mount transition",
                workspaceRoots = listOf(AgentWorkspaceRoot("workspace", workspace)),
                accessPolicy = AgentAccessPolicy(listOf(AgentPathRule(AgentWorkspacePath("workspace", "future-controls"),
                    setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE, AgentOperation.CREATE_FILE), recursive = true))),
            )
            val futureAudit = AcpFilesystemAuditRecorder()
            AcpFilesystemBroker.open(futureRequest, AcpFilesystemLimits(), futureAudit).use { broker ->
                val newControl = java.util.concurrent.CompletableFuture.supplyAsync {
                    withTemporaryParent(future.toString()) {
                        val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                        try { requireNotNull(invokePrivate(companion, create, AcpRuntimeClosureLimits(64, 4096, 8), pinned)) }
                        finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
                    }
                }.get(5, TimeUnit.SECONDS).also(controls::add)
                val newPath = controlPath(newControl)
                val secret = Files.writeString(newPath.resolve("future-canary.txt"), "future-controller-secret")
                denied { runBlocking { broker.readTextFile("future", secret.toString(), null, null) } }
                denied { runBlocking { broker.writeTextFile("future", secret.toString(), "must-not-land") } }
                assertEquals("future-controller-secret", Files.readString(secret))
                assertEquals(2, futureAudit.snapshot().size)
                assertTrue(futureAudit.snapshot().none { it.outcome == AcpFilesystemAuditOutcome.ALLOWED })
            }
            // A retained live staging bind must reject a later control before creating any entry.
            val staging = AcpWorkflowStagingRoot.createReadOnly("activeStaging", base)
            val retained = invokeBoundaryPrivate("retainHostStagingRoots", arrayOf(List::class.java, Function0::class.java),
                listOf(AcpSandboxRootGrant(staging, AcpSandboxRootMode.READ_ONLY)), {}) as List<*>
            try {
                withTemporaryParent(staging.path.toString()) {
                    val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                    try { denied { invokePrivate(companion, create, AcpRuntimeClosureLimits(64, 4096, 8), pinned) } }
                    finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
                }
                assertTrue(Files.list(staging.path).use { it.findAny().isEmpty })
                val stagingAlias = alias(staging.path, "active-staging-alias")
                withTemporaryParent(stagingAlias.toString()) {
                    val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                    try { denied { invokePrivate(companion, create, AcpRuntimeClosureLimits(64, 4096, 8), pinned) } }
                    finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
                }
                assertTrue(Files.list(staging.path).use { it.findAny().isEmpty })
                val nested = Files.createDirectory(staging.path.resolve("nested-mount"))
                command("mount", "-t", "tmpfs", "-o", "size=1048576,nr_inodes=32", "tmpfs", nested.toString())
                try {
                    val nestedFailure = assertFailsWith<IOException> {
                        invokeBoundaryPrivate("retainHostStagingRoots", arrayOf(List::class.java, Function0::class.java),
                            listOf(AcpSandboxRootGrant(staging, AcpSandboxRootMode.READ_ONLY)), {})
                    }
                    assertTrue(nestedFailure.message.orEmpty().contains("nested mount"))
                    withTemporaryParent(nested.toString()) {
                        val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                        try { denied { invokePrivate(companion, create, AcpRuntimeClosureLimits(64, 4096, 8), pinned) } }
                        finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
                    }
                    assertTrue(Files.list(nested).use { it.findAny().isEmpty })
                } finally {
                    command("umount", nested.toString())
                    Files.delete(nested)
                }
            } finally {
                invokeBoundaryPrivate("cleanupLaunchResources", arrayOf(List::class.java,
                    Class.forName("decompengine.acp.SandboxEnvironmentFile"), List::class.java), emptyList<Any>(), null, retained)
            }
            withTemporaryParent(staging.path.toString()) {
                val pinned = requireNotNull(invokeBoundaryPrivate("sandboxControlTemporaryParent", emptyArray()))
                try { invokePrivate(companion, create, AcpRuntimeClosureLimits(64, 4096, 8), pinned).also { control ->
                    assertTrue(control != null)
                    invokePrivate(control, type.getDeclaredMethod("deleteAndProve"))
                } } finally { invokePrivate(pinned, AutoCloseable::class.java.getMethod("close")) }
            }
            assertTrue(Files.list(staging.path).use { it.findAny().isEmpty })
            // A replaced control name stays quarantined at both admitted and retained-fd locations.
            val original = firstPath
            val held = parent.resolve("retained-private-control")
            Files.move(original, held)
            Files.createDirectory(original)
            try {
                denied { invokePrivate(first, type.getDeclaredMethod("deleteAndProve")) }
                denied { requireAcpPrivateControlsUnexposed(held.resolve("private-child/canary.txt"), false) }
                denied { requireAcpPrivateControlsUnexposed(original, true) }
                AcpFilesystemBroker.open(request(ancestorAlias, "ordinary.txt"), AcpFilesystemLimits(), AcpFilesystemAuditRecorder()).use { broker ->
                    assertEquals("ordinary-updated", runBlocking { broker.readTextFile("quarantined-disjoint",
                        ancestorAlias.resolve("ordinary.txt").toString(), null, null) }.content)
                }
            } finally {
                Files.delete(original)
                Files.move(held, original)
            }
            assertEquals("controller-secret-canary", Files.readString(canary))
            val interrupted = assertFailsWith<IOException> {
                invokePrivate(first, guard, workspace, { throw IOException("bounded-checkpoint") })
            }
            assertEquals("bounded-checkpoint", interrupted.message)
            val closure = Files.createDirectory(workspace.resolve("ordinary-runtime-closure"))
            repeat(128) { index -> Files.writeString(closure.resolve("file-$index"), "ordinary-$index") }
            val closureStarted = System.nanoTime()
            val digest = calculateAcpRuntimeManifestSha256(closure, AcpRuntimeClosureLimits(256, 8192, 8))
            assertTrue(digest.matches(Regex("[0-9a-f]{64}")))
            println("private-control-bind-probe: ordinary128fileClosureMilliseconds=" +
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closureStarted))
            repeat(4096 - 128) { index -> Files.writeString(closure.resolve("scale-$index"), "ordinary-$index") }
            val scaleLimits = AcpRuntimeClosureLimits(8192, 131072, 8)
            val retainedDescriptorCount = openDescriptorCount()
            val scaleStarted = System.nanoTime()
            val scaleDigest = calculateAcpRuntimeManifestSha256(closure, scaleLimits)
            verifiedScaleDigest = scaleDigest
            assertTrue(scaleDigest.matches(Regex("[0-9a-f]{64}")))
            assertEquals(4096L, Files.list(closure).use { it.count() })
            assertEquals(retainedDescriptorCount, openDescriptorCount(), "successful scope must release retained descriptors")
            println("private-control-bind-probe: ordinary4096fileClosureMilliseconds=" +
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - scaleStarted))
            println("private-control-bind-probe: scaleEntries=4097 activeControls=${controls.size} actualBindMounts=${mounts.size}")

            // A second invocation can register and remove a real control while the manifest is
            // running. Independent scope descriptors reconcile proved disjoint deletion.
            val registryMonitor = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
                .getDeclaredField("ACTIVE_PRIVATE_CONTROLS").apply { isAccessible = true }.get(null)
            var checks = 0
            var registryChanged = false
            val churnDigest = calculateAcpRuntimeManifestSha256(closure, scaleLimits) {
                    if (++checks >= 400 && !registryChanged && !Thread.holdsLock(registryMonitor)) {
                        java.util.concurrent.CompletableFuture.runAsync {
                            val concurrent = newControl()
                            invokePrivate(concurrent, type.getDeclaredMethod("deleteAndProve"))
                            controls.remove(concurrent)
                        }.get(5, TimeUnit.SECONDS)
                        registryChanged = true
                    }
                }
            assertTrue(registryChanged)
            assertEquals(scaleDigest, churnDigest)
            assertEquals(retainedDescriptorCount, openDescriptorCount(), "registry refresh must release retained descriptors")

            checks = 0
            var controlModeChanged = false
            try {
                val modeFailure = assertFailsWith<IOException> {
                    calculateAcpRuntimeManifestSha256(closure, scaleLimits) {
                        if (++checks == 400) {
                            Files.setPosixFilePermissions(firstPath, OWNER_ONLY + PosixFilePermission.GROUP_READ)
                            controlModeChanged = true
                        }
                    }
                }
                assertTrue(controlModeChanged)
                assertTrue(modeFailure.message.orEmpty().contains("private directory descriptor identity changed"), modeFailure.toString())
            } finally {
                if (controlModeChanged) Files.setPosixFilePermissions(firstPath, OWNER_ONLY)
            }
            assertEquals(retainedDescriptorCount, openDescriptorCount(), "control metadata drift must release retained descriptors")

            val largeSource = workspace.resolve("guarded-large-runtime")
            val largeBlock = ByteArray(1024 * 1024) { index -> (index and 0xff).toByte() }
            Files.newOutputStream(largeSource, StandardOpenOption.CREATE_NEW).use { output ->
                repeat(64) { output.write(largeBlock) }
            }
            val largeLimits = AcpRuntimeClosureLimits(10000, 536870912, 32)
            assertEquals(64L * 1024 * 1024, Files.size(largeSource))
            val largeDigest = calculateAcpRuntimeManifestSha256(largeSource, largeLimits)
            assertTrue(largeDigest.matches(Regex("[0-9a-f]{64}")))
            var byteCheckpoints = 0
            controlModeChanged = false
            try {
                val chunkFailure = assertFailsWith<IOException> {
                    calculateAcpRuntimeManifestSha256(largeSource, largeLimits) {
                        if (Thread.currentThread().stackTrace.any { it.methodName == "copyReadableTo" } && ++byteCheckpoints == 16) {
                            Files.setPosixFilePermissions(firstPath, OWNER_ONLY + PosixFilePermission.GROUP_READ)
                            controlModeChanged = true
                        }
                    }
                }
                assertTrue(controlModeChanged)
                assertTrue(chunkFailure.message.orEmpty().contains("private directory descriptor identity changed"), chunkFailure.toString())
            } finally {
                if (controlModeChanged) Files.setPosixFilePermissions(firstPath, OWNER_ONLY)
            }
            val copyControl = newControl(largeLimits)
            byteCheckpoints = 0
            var controlDuringCopy = false
            val copiedSnapshot = requireNotNull(invokeBoundaryPrivate("stagePrivateRuntimeSnapshot", arrayOf(Path::class.java,
                    AcpRuntimeClosureLimits::class.java, type, Function0::class.java, RuntimeCopyStatistics::class.java), largeSource, largeLimits, copyControl, {
                        if (Thread.currentThread().stackTrace.any { it.methodName == "copyReadableTo" } && ++byteCheckpoints == 16) {
                            val concurrent = newControl()
                            invokePrivate(concurrent, type.getDeclaredMethod("deleteAndProve"))
                            controls.remove(concurrent)
                            controlDuringCopy = true
                        }
                    }, null))
            assertTrue(controlDuringCopy)
            val copiedSource = invokePrivate(copiedSnapshot, copiedSnapshot.javaClass.getDeclaredMethod("getSource")) as Path
            // Source lives inside its exact private owner; compare all copied bytes directly.
            assertEquals(Files.size(largeSource), Files.size(copiedSource))
            assertEquals(Files.mismatch(largeSource, copiedSource), -1L)
            val copiedContainer = requireNotNull(invokePrivate(copiedSnapshot, copiedSnapshot.javaClass.getDeclaredMethod("getContainer")))
            invokePrivate(copiedContainer, copiedContainer.javaClass.getDeclaredMethod("deleteAndProve"))
            assertTrue(Files.list(controlPath(copyControl)).use { it.findAny().isEmpty }, "successful copy cleanup must be proved")
            assertEquals(largeDigest, calculateAcpRuntimeManifestSha256(largeSource, largeLimits))
            invokePrivate(copyControl, type.getDeclaredMethod("deleteAndProve"))
            controls.remove(copyControl)
            assertEquals(retainedDescriptorCount, openDescriptorCount(), "large hash/copy refusal must release retained descriptors")
            val cancelledCopyControl = newControl(largeLimits)
            byteCheckpoints = 0
            val cancelledCopy = assertFailsWith<IOException> {
                invokeBoundaryPrivate("stagePrivateRuntimeSnapshot", arrayOf(Path::class.java,
                    AcpRuntimeClosureLimits::class.java, type, Function0::class.java, RuntimeCopyStatistics::class.java), largeSource, largeLimits, cancelledCopyControl, {
                        if (Thread.currentThread().stackTrace.any { it.methodName == "copyReadableTo" } && ++byteCheckpoints == 16) {
                            throw IOException("injected partial-copy cancellation")
                        }
                    }, null)
            }
            assertEquals("injected partial-copy cancellation", cancelledCopy.message)
            assertTrue(Files.list(controlPath(cancelledCopyControl)).use { it.findAny().isEmpty }, "failed partial copy cleanup must be proved")
            invokePrivate(cancelledCopyControl, type.getDeclaredMethod("deleteAndProve"))
            controls.remove(cancelledCopyControl)
            assertEquals(retainedDescriptorCount, openDescriptorCount())
            println("private-control-bind-probe: actual64MiBHashPassed=true liveChunkModeDriftRefused=true disjointCopyRegistryChurnPassed=true partialCopyCancellationCleaned=true")

            // Keep the original mountinfo handle: moving an existing bind and restoring it before
            // the final table comparison must still leave a detectable kernel event.
            val mountSource = Files.createDirectory(workspace.resolve("mount-event-source"))
            val mountInitial = alias(mountSource, "mount-event-initial")
            val mountMoved = Files.createDirectory(base.resolve("mount-event-moved"))
            fun mountIdentity(path: Path) = requireNotNull(LinuxFilesystemSyscalls.openAbsolutePathOrNull(path))
                .use { LinuxFilesystemSyscalls.identity(it.fd) }
            val movedIdentity = mountIdentity(mountInitial)
            val mountSlot = mounts.indexOf(mountInitial)
            fun moveMount(source: Path, destination: Path) {
                assertEquals(source, mounts[mountSlot])
                assertEquals(movedIdentity.mountId, mountIdentity(source).mountId)
                val result = nativeLibrary.getFunction("mount").invokeInt(arrayOf(
                    source.toString(), destination.toString(), null, com.sun.jna.NativeLong(0x2000), null,
                ))
                val errno = com.sun.jna.Native.getLastError()
                assertEquals(0, result, "native MS_MOVE $source to $destination failed: errno=$errno")
                // Transfer cleanup ownership immediately after the successful kernel operation.
                mounts[mountSlot] = destination
                val relocated = mountIdentity(destination)
                assertEquals(movedIdentity.mountId, relocated.mountId, "MS_MOVE must retain the exact mount")
                assertEquals(movedIdentity.key, relocated.key, "MS_MOVE must retain the exact bind root")
                assertNotEquals(movedIdentity.mountId, mountIdentity(source).mountId, "source must no longer own the moved mount")
            }
            var mountChanged = false
            val mountFailure = assertFailsWith<IOException> {
                calculateAcpRuntimeManifestSha256(closure, scaleLimits) {
                    // Mutate after the immutable snapshot is retained, before this checkpoint's
                    // poll. Counting callbacks also counts mount-table records and is host-dependent.
                    val scopeFrames = Thread.currentThread().stackTrace.filter {
                        it.className == "decompengine.acp.RuntimePrivateControlScope"
                    }
                    if (!mountChanged && scopeFrames.any { it.methodName == "checkpointLocked" } &&
                        scopeFrames.any { it.methodName == "requireDescriptor" }) {
                        moveMount(mountInitial, mountMoved)
                        moveMount(mountMoved, mountInitial)
                        mountChanged = true
                    }
                }
            }
            assertTrue(mountChanged)
            assertTrue(mountFailure.message.orEmpty().contains("host mounts changed"), mountFailure.toString())
            assertEquals(retainedDescriptorCount, openDescriptorCount(), "mount drift must release retained descriptors")

            val replacedFile = Files.writeString(workspace.resolve("manifest-file-replacement"), "ordinary-old-content")
            var replaced = false
            val replacementFailure = assertFailsWith<IOException> {
                calculateAcpRuntimeManifestSha256(replacedFile, AcpRuntimeClosureLimits(16, 4096, 8)) {
                    if (!replaced && Thread.currentThread().stackTrace.any { it.methodName == "sha256" }) {
                        Files.delete(replacedFile)
                        Files.writeString(replacedFile, "replacement-content")
                        replaced = true
                    }
                }
            }
            assertTrue(replaced)
            assertTrue(replacementFailure.message.orEmpty().contains("authenticated source pathname") ||
                replacementFailure.message.orEmpty().contains("descriptor pathname changed during inspection"), replacementFailure.toString())
            assertEquals("replacement-content", Files.readString(replacedFile))
            assertEquals(retainedDescriptorCount, openDescriptorCount(), "unknown descriptor names must release the scope")

            // A bind root can change physical root coordinates without changing its mount id.
            // Cross-mount scopes retain the full guard and reject before hashing private bytes.
            val renameSource = Files.createDirectory(workspace.resolve("rename-source"))
            Files.writeString(renameSource.resolve("ordinary.txt"), "ordinary-before-rename")
            val renameAlias = alias(renameSource, "rename-alias")
            val hiddenSource = firstPath.resolve("renamed-runtime")
            checks = 0
            var renamed = false
            try {
                denied {
                    calculateAcpRuntimeManifestSha256(renameAlias, AcpRuntimeClosureLimits(64, 4096, 8)) {
                        if (!renamed && Thread.currentThread().stackTrace.any { it.methodName == "readIdentity" }) {
                            Files.move(renameSource, hiddenSource)
                            Files.writeString(hiddenSource.resolve("ordinary.txt"), "controller-secret-after-rename")
                            renamed = true
                        }
                    }
                }
                assertTrue(renamed)
                assertEquals("controller-secret-after-rename", Files.readString(hiddenSource.resolve("ordinary.txt")))
            } finally {
                if (renamed) Files.move(hiddenSource, renameSource)
            }
            assertEquals(scaleDigest, calculateAcpRuntimeManifestSha256(closure, scaleLimits))
            println("private-control-bind-probe: scoped manifest scale, concurrent registry, mount restore, bind rename passed")
            println("private-control-bind-probe: all native controls passed")
        } catch (failure: Throwable) {
            probeFailure = failure
            throw failure
        } finally {
            var cleanupFailure: Throwable? = null
            fun clean(action: () -> Unit) {
                try { action() } catch (failure: Throwable) {
                    cleanupFailure?.addSuppressed(failure) ?: run { cleanupFailure = failure }
                }
            }
            mounts.asReversed().forEach { mount -> clean { command("umount", mount.toString()) } }
            controls.asReversed().forEach { control ->
                clean {
                    val path = controlPath(control)
                    try { invokePrivate(control, type.getDeclaredMethod("deleteAndProve")) }
                    catch (failure: AcpCleanupProofFailure) {
                        assertFalse(Files.exists(path), "failed cleanup must retain controls until a later proved removal")
                    }
                }
            }
            cleanupFailure?.let { failure -> probeFailure?.addSuppressed(failure) ?: throw failure }
        }
        // A deleted control cannot retain a stale-inode restriction on later ordinary directories.
        requireAcpPrivateControlsUnexposed(workspace, true)
        val closure = workspace.resolve("ordinary-runtime-closure")
        val scaleLimits = AcpRuntimeClosureLimits(8192, 131072, 8)
        assertEquals(verifiedScaleDigest, calculateAcpRuntimeManifestSha256(closure, scaleLimits))
        var emptyChecks = 0
        var admittedFromEmpty = false
        val emptyDigest = calculateAcpRuntimeManifestSha256(closure, scaleLimits) {
                if (++emptyChecks == 400) {
                    val concurrent = newControl()
                    try { invokePrivate(concurrent, type.getDeclaredMethod("deleteAndProve")) }
                    finally { controls.remove(concurrent) }
                    admittedFromEmpty = true
                }
            }
        assertTrue(admittedFromEmpty)
        assertEquals(verifiedScaleDigest, emptyDigest)
    }

    @Test
    fun `systemd runtime ceiling uses one authenticated millisecond value`() {
        val cleanup = acpSandboxCleanupTimeoutMicros()
        assertEquals(cleanup + 1_000L, acpSandboxRuntimeMaximumMicros(Duration.ofNanos(1)))
        assertEquals(cleanup + 1_000L, acpSandboxRuntimeMaximumMicros(Duration.ofMillis(1)))
        assertEquals(
            cleanup + 2_000L,
            acpSandboxRuntimeMaximumMicros(Duration.ofMillis(1).plusNanos(1)),
        )
    }

    @Test
    fun `mandatory command fragment isolates namespaces and never weakens bubblewrap`() {
        val arguments = acpBubblewrapIsolationArguments()
        listOf(
            "--unshare-all", "--unshare-user", "--new-session", "--die-with-parent",
            "--clearenv", "--disable-userns", "--assert-userns-disabled", "--cap-drop",
            "--proc", "--dev", "--tmpfs",
        ).forEach { assertTrue(it in arguments) }
        assertFalse("--share-net" in arguments)
        assertFalse("--not-a-security-boundary" in arguments)
        assertFalse("--block-fd" in arguments)
        listOf(
            "261.1",
            "261.1\n",
            "255.4-1ubuntu8.16\n",
            "252.30-1~deb12u2\r\n",
        ).forEach { assertTrue(isValidSystemdManagerVersionOutput(it), it) }
        listOf(
            "",
            "systemd 261.1\n",
            " 261.1\n",
            "261.1 packaged\n",
            "261.1\nignored",
            "261.1\n\n",
            "1".repeat(129),
        ).forEach { assertFalse(isValidSystemdManagerVersionOutput(it), it) }
        var committed = false
        commitSandboxAuthorization(object : OutputStream() {
            override fun write(value: Int) {
                committed = value == 'G'.code
                throw IOException("ambiguous peer close after delivery")
            }
        })
        assertTrue(committed)
    }

    @Test
    fun `missing digest mismatched and mutable ancestor security tools fail closed`() {
        assertFailsWith<IOException> {
            LinuxBubblewrapBoundary.prepare(
                syntheticConfiguration(Path.of("/definitely-absent/decomp-bwrap"), "0".repeat(64)),
            )
        }
        AcpLiveContractHost.requireCapability(Files.isExecutable(BWRAP), { "digest mismatch probe requires /usr/bin/bwrap" })
        assertFailsWith<IOException> {
            LinuxBubblewrapBoundary.prepare(syntheticConfiguration(BWRAP, "0".repeat(64)))
        }
        AcpLiveContractHost.requireCapability(Files.isExecutable(BASH), { "ancestor-chain probe requires /usr/bin/bash" })
        val mutableParent = createTempDirectory("acp-mutable-tool-parent-").toAbsolutePath().normalize()
        val copiedTool = mutableParent.resolve("bash")
        Files.copy(BASH, copiedTool)
        Files.setPosixFilePermissions(copiedTool, OWNER_EXECUTABLE)
        assertFailsWith<IOException> {
            PinnedSecurityExecutable.pin(copiedTool, "mutable-parent tool", sha256(copiedTool))
        }
        val linkedParent = mutableParent.resolve("bin-link")
        Files.createSymbolicLink(linkedParent, Path.of("/usr/bin"))
        assertFailsWith<IOException> {
            PinnedSecurityExecutable.pin(linkedParent.resolve("bash"), "symlinked tool", sha256(BASH))
        }
        val attributed = mutableParent.resolve("attributed-tool")
        Files.copy(BASH, attributed)
        val attributeView = Files.getFileAttributeView(attributed, UserDefinedFileAttributeView::class.java)
        val attributeCreated = runCatching {
            attributeView?.write("decomp-acp-test", ByteBuffer.wrap(byteArrayOf(1))) ?: return@runCatching false
            true
        }.getOrDefault(false)
        if (attributeCreated) {
            Files.setPosixFilePermissions(attributed, OWNER_READ_EXECUTE)
            // An ordinary user attribute is stable metadata, not write authority, and is accepted.
            requireSafeSandboxTrustExtendedAttributes(attributed)
        }
        if (Files.isExecutable(SETFACL)) {
            val aclPath = mutableParent.resolve("acl-tool")
            Files.copy(BASH, aclPath)
            Files.setPosixFilePermissions(aclPath, OWNER_READ_EXECUTE)
            val setAcl = ProcessBuilder(
                SETFACL.toString(), "-m", "u:65534:rw", aclPath.toString(),
            ).redirectErrorStream(true).start()
            setAcl.inputStream.readNBytes(4096)
            if (setAcl.waitFor(3, TimeUnit.SECONDS) && setAcl.exitValue() == 0) {
                assertFailsWith<IOException> { requireSafeSandboxTrustExtendedAttributes(aclPath) }
            }
        }
        repeat(5) { Files.writeString(mutableParent.resolve("entry-$it"), "x") }
        LinuxFilesystemSyscalls.openRoot(mutableParent).use { directory ->
            assertFailsWith<LinuxResourceLimitException> {
                LinuxFilesystemSyscalls.directoryEntryNames(directory, maximumEntries = 4)
            }
        }
        val pinnedFilePath = mutableParent.resolve("pinned-mode-file")
        val heldFilePath = mutableParent.resolve("pinned-mode-file-held")
        Files.writeString(pinnedFilePath, "authorized")
        LinuxFilesystemSyscalls.openAbsolutePathOrNull(pinnedFilePath)!!.use { pinned ->
            val expectedKey = pinned.identity.key
            val expectedMountId = pinned.identity.mountId
            Files.move(pinnedFilePath, heldFilePath)
            Files.writeString(pinnedFilePath, "replacement")
            Files.setPosixFilePermissions(pinnedFilePath, OWNER_READ_WRITE)
            LinuxFilesystemSyscalls.chmodPinned(pinned, 0x140)
            val after = LinuxFilesystemSyscalls.identity(pinned.fd)
            assertEquals(expectedKey, after.key)
            assertEquals(expectedMountId, after.mountId)
            assertEquals(OWNER_READ_EXECUTE, Files.getPosixFilePermissions(heldFilePath))
            assertEquals(OWNER_READ_WRITE, Files.getPosixFilePermissions(pinnedFilePath))
        }
        val pinnedDirectoryPath = mutableParent.resolve("pinned-mode-directory")
        val heldDirectoryPath = mutableParent.resolve("pinned-mode-directory-held")
        Files.createDirectory(pinnedDirectoryPath)
        LinuxFilesystemSyscalls.openAbsolutePathOrNull(pinnedDirectoryPath)!!.use { pinned ->
            val expectedKey = pinned.identity.key
            val expectedMountId = pinned.identity.mountId
            Files.move(pinnedDirectoryPath, heldDirectoryPath)
            Files.createDirectory(pinnedDirectoryPath)
            Files.setPosixFilePermissions(pinnedDirectoryPath, OWNER_ONLY)
            LinuxFilesystemSyscalls.chmodPinned(pinned, 0x140)
            val after = LinuxFilesystemSyscalls.identity(pinned.fd)
            assertEquals(expectedKey, after.key)
            assertEquals(expectedMountId, after.mountId)
            assertEquals(OWNER_READ_EXECUTE, Files.getPosixFilePermissions(heldDirectoryPath))
            assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(pinnedDirectoryPath))
        }
        val wide = createTempDirectory("acp-cleanup-wide-").toAbsolutePath().normalize()
        repeat(5) { Files.writeString(wide.resolve("entry-$it"), "x") }
        LinuxFilesystemSyscalls.openRoot(wide).use { directory ->
            assertFailsWith<LinuxResourceLimitException> {
                deletePrivateTreeContents(directory, AcpRuntimeClosureLimits(4, 1024, 4))
            }
        }
        clearStaging(wide)
        Files.delete(wide)

        val deep = createTempDirectory("acp-cleanup-deep-").toAbsolutePath().normalize()
        var nested = deep
        repeat(4) { depth ->
            nested = Files.createDirectory(nested.resolve("depth-$depth"))
        }
        LinuxFilesystemSyscalls.openRoot(deep).use { directory ->
            assertFailsWith<LinuxResourceLimitException> {
                deletePrivateTreeContents(directory, AcpRuntimeClosureLimits(32, 1024, 2))
            }
        }
        clearStaging(deep)
        Files.delete(deep)

        val oversized = createTempDirectory("acp-cleanup-bytes-").toAbsolutePath().normalize()
        Files.write(oversized.resolve("large"), ByteArray(2048))
        LinuxFilesystemSyscalls.openRoot(oversized).use { directory ->
            assertFailsWith<LinuxResourceLimitException> {
                deletePrivateTreeContents(directory, AcpRuntimeClosureLimits(4, 1024, 2))
            }
        }
        clearStaging(oversized)
        Files.delete(oversized)
    }

    @Test
    fun `static helper attests inherited or closed stdin and denies malformed protocols`() {
        requireCompiledFixtures()
        val success = runDirectGate("PUBLIC_VALUE=visible\u0000".toByteArray(), "GZ".toByteArray())
        assertEquals(0, success.first, success.second)
        assertEquals("visible:Z\n", success.second)
        val closed = runDirectGate(
            "PUBLIC_VALUE=visible\u0000".toByteArray(),
            "GZ".toByteArray(),
            stdinDispositionArgument = AcpSandboxStdinDisposition.CLOSED_BEFORE_EXEC.protocolArgument,
        )
        assertEquals(80, closed.first, closed.second)
        assertEquals("", closed.second)
        val unknownDisposition = runDirectGate(
            "PUBLIC_VALUE=visible\u0000".toByteArray(),
            "GZ".toByteArray(),
            stdinDispositionArgument = "closed-after-exec",
        )
        assertNotEquals(0, unknownDisposition.first)
        assertEquals("", unknownDisposition.second)
        listOf(ByteArray(0), "XZ".toByteArray()).forEach { input ->
            val denied = runDirectGate("PUBLIC_VALUE=visible\u0000".toByteArray(), input)
            assertNotEquals(0, denied.first)
            assertEquals("", denied.second)
        }
        val malformed = runDirectGate("B=2\u0000A=1\u0000".toByteArray(), "GZ".toByteArray())
        assertNotEquals(0, malformed.first)
        assertEquals("", malformed.second)
        val exactPwd = runDirectGate(
            "PUBLIC_VALUE=visible\u0000".toByteArray(),
            "GZ".toByteArray(),
            bootstrapEnvironment = mapOf("PWD" to Path.of("/proc/self/cwd").toRealPath().toString()),
        )
        assertEquals(0, exactPwd.first, exactPwd.second)
        assertEquals("visible:Z\n", exactPwd.second)
        val polluted = runDirectGate(
            "PUBLIC_VALUE=visible\u0000".toByteArray(),
            "GZ".toByteArray(),
            bootstrapEnvironment = mapOf("UNEXPECTED" to "untrusted"),
        )
        assertNotEquals(0, polluted.first)
        assertEquals("", polluted.second)
        val script = createTempDirectory("acp-gate-script-").resolve("script")
        script.writeText("#!/bin/sh\nprintf EXECUTED\n")
        Files.setPosixFilePermissions(script, OWNER_EXECUTABLE)
        val scriptDenied = runDirectGate(ByteArray(0), "G".toByteArray(), script, emptyList())
        assertNotEquals(0, scriptDenied.first)
        assertEquals("", scriptDenied.second)
    }

    @Test
    fun `Ninja query purpose alone requires closed stdin separate pipes and no ambient roots`() {
        fun launch(
            purpose: AcpSandboxLaunchPurpose,
            stdin: AcpSandboxStdinDisposition,
            stagingRoots: List<AcpSandboxRootGrant> = emptyList(),
            emptyDirectories: List<Path> = emptyList(),
        ) = AcpSandboxLaunch(
            command = listOf("/usr/bin/ninja", "-t", "compdb"),
            environment = emptyMap(),
            workingDirectory = Path.of("/build"),
            resourceLimits = TEST_LIMITS,
            maximumWallDuration = Duration.ofSeconds(5),
            readOnlyMounts = emptyList(),
            stagingRoots = stagingRoots,
            purpose = purpose,
            emptyDirectories = emptyDirectories,
            stdinDisposition = stdin,
        )

        assertFailsWith<IllegalArgumentException> {
            launch(
                AcpSandboxLaunchPurpose.NINJA_COMPDB_QUERY,
                AcpSandboxStdinDisposition.INHERITED_PIPE,
            )
        }
        listOf(AcpSandboxLaunchPurpose.OUTER_AGENT, AcpSandboxLaunchPurpose.TERMINAL).forEach { purpose ->
            assertFailsWith<IllegalArgumentException> {
                launch(purpose, AcpSandboxStdinDisposition.CLOSED_BEFORE_EXEC)
            }
        }
        assertFailsWith<IllegalArgumentException> {
            launch(
                AcpSandboxLaunchPurpose.NINJA_COMPDB_QUERY,
                AcpSandboxStdinDisposition.CLOSED_BEFORE_EXEC,
                emptyDirectories = listOf(Path.of("/build")),
            )
        }

        val stagingParent = createTempDirectory("acp-ninja-purpose-").toAbsolutePath().normalize()
        val staging = AcpWorkflowStagingRoot.createReadOnly("ninja-stage", stagingParent)
        try {
            assertFailsWith<IllegalArgumentException> {
                launch(
                    AcpSandboxLaunchPurpose.NINJA_COMPDB_QUERY,
                    AcpSandboxStdinDisposition.CLOSED_BEFORE_EXEC,
                    stagingRoots = listOf(AcpSandboxRootGrant(staging, AcpSandboxRootMode.READ_ONLY)),
                )
            }
        } finally {
            Files.deleteIfExists(staging.path)
            Files.deleteIfExists(stagingParent)
        }

        val query = launch(
            AcpSandboxLaunchPurpose.NINJA_COMPDB_QUERY,
            AcpSandboxStdinDisposition.CLOSED_BEFORE_EXEC,
        )
        val configuration = syntheticConfiguration(
            Path.of("/definitely-absent/decomp-bwrap"),
            "0".repeat(64),
        )
        requireAcpSandboxLaunchPolicy(configuration, query, mergeError = false)
        assertFailsWith<IOException> {
            requireAcpSandboxLaunchPolicy(configuration, query, mergeError = true)
        }
    }

    @Test
    fun `Ninja runtime closure is immutable bounded manifested and exact at protected destinations`() {
        val manifest = "a".repeat(64)
        fun mount(source: String, destination: String, expected: String? = manifest) =
            AcpSandboxReadOnlyMount(Path.of(source), Path.of(destination), expected)

        val trusted = mount(
            "/usr/lib64/decomp-ninja-lib.so",
            "/usr/lib64/decomp-ninja-lib.so",
        )
        val supplied = mutableListOf(trusted)
        val configuration = syntheticConfiguration(
            Path.of("/definitely-absent/decomp-bwrap"),
            "0".repeat(64),
            ninjaCompdbRuntimeMounts = supplied,
        )
        supplied.clear()
        assertEquals(listOf(trusted), configuration.ninjaCompdbRuntimeMounts)
        assertFailsWith<IllegalArgumentException> {
            syntheticConfiguration(
                Path.of("/definitely-absent/decomp-bwrap"),
                "0".repeat(64),
                ninjaCompdbRuntimeMounts = listOf(
                    mount("/usr/lib64/unmanifested.so", "/usr/lib64/unmanifested.so", null),
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            syntheticConfiguration(
                Path.of("/definitely-absent/decomp-bwrap"),
                "0".repeat(64),
                agentRuntimeMounts = listOf(
                    mount("/usr/lib64/agent.so", "/usr/lib64/agent.so"),
                ),
                ninjaCompdbRuntimeMounts = (0 until MAXIMUM_SANDBOX_MOUNTS).map { index ->
                    mount("/opt/ninja-lib-$index", "/usr/lib64/decomp-ninja-lib-$index.so")
                },
            )
        }

        val executable = mount("/usr/bin/ninja", "/usr/bin/ninja")
        val buildTree = mount("/opt/decomp-ninja-build", "/build")
        fun query(runtime: List<AcpSandboxReadOnlyMount>) = AcpSandboxLaunch(
            command = listOf("/usr/bin/ninja", "-f", "build.ninja", "-t", "compdb", "cc"),
            environment = emptyMap(),
            workingDirectory = Path.of("/build"),
            resourceLimits = TEST_LIMITS,
            maximumWallDuration = Duration.ofSeconds(5),
            readOnlyMounts = listOf(executable, buildTree) + runtime,
            stagingRoots = emptyList(),
            purpose = AcpSandboxLaunchPurpose.NINJA_COMPDB_QUERY,
            stdinDisposition = AcpSandboxStdinDisposition.CLOSED_BEFORE_EXEC,
        )

        requireAcpSandboxLaunchPolicy(configuration, query(listOf(trusted)), mergeError = false)
        listOf(
            emptyList(),
            listOf(mount("/usr/lib64/replacement.so", trusted.destination.toString())),
            listOf(mount(trusted.source.toString(), trusted.destination.toString(), "b".repeat(64))),
            listOf(trusted, mount("/lib64/unconfigured.so", "/lib64/unconfigured.so")),
        ).forEach { runtime ->
            assertFailsWith<IOException> {
                requireAcpSandboxLaunchPolicy(configuration, query(runtime), mergeError = false)
            }
        }

        val outerConfiguration = syntheticConfiguration(
            Path.of("/definitely-absent/decomp-bwrap"),
            "0".repeat(64),
            agentRuntimeMounts = listOf(trusted),
        )
        val outer = query(listOf(trusted)).copy(
            purpose = AcpSandboxLaunchPurpose.OUTER_AGENT,
            stdinDisposition = AcpSandboxStdinDisposition.INHERITED_PIPE,
        )
        requireAcpSandboxLaunchPolicy(outerConfiguration, outer, mergeError = false)
        assertFailsWith<IOException> {
            requireAcpSandboxLaunchPolicy(
                outerConfiguration,
                outer.copy(readOnlyMounts = listOf(
                    executable,
                    buildTree,
                    mount("/usr/lib64/replacement.so", trusted.destination.toString()),
                )),
                mergeError = false,
            )
        }
    }

    @Test
    fun `live boundary hides host data isolates network and launches concurrently through static helpers`() {
        requireLiveHost()
        val observed = mutableListOf<List<String>>()
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = AcpSandboxCommandObserver { command ->
                observed.add(command)
                assertPrivateSnapshotLayering(command)
            },
        )
        try {
            val workspace = createTempDirectory("acp-private-anchor-").toAbsolutePath().normalize()
            val secret = workspace.resolve("host-only.txt").also { it.writeText("must stay hidden") }
            launchAndAwait(
                boundary,
                listOf("visibility", workspace.toString(), secret.toString()),
                emptyDirectories = listOf(workspace),
            )
            val net = launchAndAwait(boundary, listOf("netns"), captureOutput = true)
            assertNotEquals(Files.readSymbolicLink(Path.of("/proc/self/ns/net")).toString(), net.trim())
            val longLived = boundary.launch(probeLaunch(listOf("terminal-sleep")), true) {}
            try {
                val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
                val concurrent = boundary.launch(probeLaunch(listOf("netns")), true) {
                    if (System.nanoTime() >= deadline) throw IOException("concurrent launch serialized")
                }
                assertTrue(concurrent.process.waitFor(5, TimeUnit.SECONDS))
                assertEquals(0, concurrent.process.exitValue())
                concurrent.awaitCleanup(Duration.ofSeconds(5))
                assertTrue(longLived.process.isAlive)
                val launches = boundary.evidence(null).launches.takeLast(2)
                assertNotEquals(
                    launches[0].environment.device to launches[0].environment.inode,
                    launches[1].environment.device to launches[1].environment.inode,
                )
            } finally {
                longLived.destroyForcibly()
                longLived.awaitCleanup(Duration.ofSeconds(5))
            }
            observed.forEach { command ->
                assertEquals(PRLIMIT.toString(), command.first())
                listOf(SYSTEMD_RUN.toString(), BASH.toString(), "--unshare-all", "--new-session", "--clearenv")
                    .forEach { assertTrue(it in command) }
                assertTrue(command.any { it.contains("exec 4<") })
                assertTrue("--property=OOMPolicy=kill" in command)
                assertFalse(command.any { it.startsWith("--property=MemoryOOMGroup=") })
                assertTrue("--ro-bind-fd" in command)
                assertTrue("/decomp-acp-internal/gate-helper" in command)
                assertFalse("--block-fd" in command)
                assertFalse(command.any { it.contains("flock") })
            }
            val evidence = boundary.evidence(null)
            assertEquals(6, evidence.securityExecutables.size)
            assertTrue(evidence.securityExecutables.all { it.mode and 0x12 == 0 })
            val configuredProbeManifest = calculateAcpRuntimeManifestSha256(PROBE)
            assertTrue(evidence.launches.all { launch ->
                launch.controllers.pidsMax == launch.resourceLimits.maximumProcesses.toLong() &&
                    launch.controllers.memoryMaxBytes == launch.resourceLimits.maximumAddressSpaceBytes &&
                    launch.controllers.memorySwapMaxBytes == 0L && launch.controllers.memoryOomGroup &&
                    launch.startGate.descriptor == 0 && launch.startGate.positiveByteRequired &&
                    launch.environment.linkCount == 0 &&
                    launch.executableMount.configuredManifestSha256 == configuredProbeManifest &&
                    launch.executableMount.manifestSha256 != configuredProbeManifest &&
                    launch.effectiveRlimits.openFilesSoft == launch.resourceLimits.maximumOpenFiles.toLong()
            })
            assertTrue(evidence.evidenceSha256.matches(Regex("[0-9a-f]{64}")))
        } finally {
            boundary.close()
        }
    }

    @Test
    fun `live Ninja query purpose closes stdin and retains separate authenticated evidence`() {
        requireLiveHost()
        val boundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        try {
            val launch = probeLaunch(listOf("netns")).copy(
                purpose = AcpSandboxLaunchPurpose.NINJA_COMPDB_QUERY,
                stdinDisposition = AcpSandboxStdinDisposition.CLOSED_BEFORE_EXEC,
            )
            val contained = boundary.launch(launch, mergeError = false) {}
            assertTrue(contained.process.waitFor(8, TimeUnit.SECONDS), "Ninja-purpose probe timed out")
            val stdout = contained.process.inputStream.readAllBytes().toString(Charsets.UTF_8)
            val stderr = contained.process.errorStream.readAllBytes().toString(Charsets.UTF_8)
            assertEquals(0, contained.process.exitValue(), stderr)
            assertTrue(stdout.isNotBlank())
            assertEquals("", stderr)
            contained.awaitCleanup(Duration.ofSeconds(5))

            val evidence = boundary.evidence(null).launches.single()
            assertEquals(AcpSandboxLaunchPurpose.NINJA_COMPDB_QUERY, evidence.purpose)
            assertEquals("closed-before-exec", evidence.stdinDisposition)
            assertFalse(evidence.mergeError)
            assertEquals(acpSandboxCanonicalStringDigest(launch.command), evidence.commandSha256)
            assertEquals(acpSandboxEmptyStagingRootsDigest(), evidence.stagingRootsSha256)
            assertEquals(acpSandboxCanonicalStringDigest(emptyList()), evidence.emptyDirectoriesSha256)
        } finally {
            boundary.close()
        }
    }

    @Test
    fun `launch hooks and cancellation at every pre-G stage leave no scope snapshot or evidence`() {
        requireLiveHost()
        AcpSandboxLaunchStage.entries.forEach { stage ->
            val before = controlDirectories()
            val units = mutableListOf<String>()
            val scopes = mutableListOf<AcpSandboxScopeIdentity>()
            val boundary = LinuxBubblewrapBoundary.prepare(
                liveConfiguration(),
                observer = unitObserver(units),
                launchHook = AcpSandboxLaunchHook { if (it == stage) throw IOException("injected $stage") },
                scopeObserver = AcpSandboxScopeObserver { identity -> scopes.add(identity) },
            )
            try {
                assertFailsWith<IOException> { boundary.launch(probeLaunch(listOf("netns")), true) {} }
                assertTrue(boundary.evidence(null).launches.isEmpty())
            } finally {
                boundary.close()
            }
            assertBoundaryResidueAbsent(before, units, scopes)
        }
        AcpSandboxLaunchStage.entries.forEach { stage ->
            val cancelled = AtomicBoolean(false)
            val units = mutableListOf<String>()
            val scopes = mutableListOf<AcpSandboxScopeIdentity>()
            val boundary = LinuxBubblewrapBoundary.prepare(
                liveConfiguration(),
                observer = unitObserver(units),
                launchHook = AcpSandboxLaunchHook { if (it == stage) cancelled.set(true) },
                scopeObserver = AcpSandboxScopeObserver { identity -> scopes.add(identity) },
            )
            try {
                assertFailsWith<IOException> {
                    boundary.launch(probeLaunch(listOf("netns")), true) {
                        if (cancelled.get()) throw IOException("injected cancellation")
                    }
                }
                assertTrue(boundary.evidence(null).launches.isEmpty())
            } finally {
                boundary.close()
            }
            units.forEach(::assertUnitAbsent)
            scopes.forEach { assertFalse(Files.exists(it.cgroupPath, LinkOption.NOFOLLOW_LINKS)) }
        }
    }

    @Test
    fun `setup restart permission ends before the first authorization decision and never returns`() {
        requireLiveHost()
        val refuseFirst = AtomicBoolean(true)
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            launchHook = AcpSandboxLaunchHook {
                if (it == AcpSandboxLaunchStage.BEFORE_SCOPE_START && refuseFirst.compareAndSet(true, false)) {
                    throw IOException("injected pre-start refusal")
                }
            },
        )
        try {
            val permit = setupRestartPermit(boundary)
            fun permitted(): Boolean = permit.holdBeforeUntrustedExecution()?.use { true } ?: false
            assertTrue(permitted())
            assertFailsWith<IOException> { boundary.launch(probeLaunch(listOf("netns")), true) {} }
            assertTrue(permitted(), "a launch refused before authorization keeps restarts")
            var revokedBeforeAuthorization = false
            val process = boundary.launch(probeLaunch(listOf("netns")), true, {}) {
                revokedBeforeAuthorization = !permitted()
            }
            assertTrue(revokedBeforeAuthorization, "restarts must end before the broker authorization decision")
            assertTrue(process.process.waitFor(8, TimeUnit.SECONDS), "sandbox probe timed out")
            process.awaitCleanup(Duration.ofSeconds(5))
            assertFalse(permitted(), "a proved cleanup never restores setup restarts")
        } finally {
            boundary.close()
        }
    }

    @Test
    fun `restarted setup attempts complete before a concurrent first authorization`() {
        requireLiveHost()
        withRepositoryTemporaryDirectory("acp-restart-barrier-") { base ->
            val temporary = Files.createDirectory(base.resolve("tmp"))
            // A child JVM keeps this deliberately injected restart out of the run's natural restart count.
            val forwarded = listOf("decompengine.acp.gateHelperExecutable", "decompengine.acp.gateHelperChecksum")
                .mapNotNull { name -> System.getProperty(name)?.let { "-D$name=$it" } }
            // The probe's own temporary root follows ChildJvm's options, so it wins.
            val process = ProcessBuilder(
                ChildJvm.command("-Djava.io.tmpdir=$temporary", "-Djna.tmpdir=$temporary") +
                    forwarded + listOf("-cp", System.getProperty("java.class.path"),
                    LinuxBubblewrapBoundaryTest::class.java.name, "setup-restart-barrier-probe", base.toString()),
            ).redirectErrorStream(true).redirectOutput(base.resolve("barrier-probe.log").toFile()).start()
            try {
                assertTrue(process.waitFor(150, TimeUnit.SECONDS), "setup restart barrier probe timed out")
                val output = Files.readString(base.resolve("barrier-probe.log"))
                assertEquals(0, process.exitValue(), output)
                assertTrue(output.contains("setup-restart-barrier-probe: all controls passed"), output)
                output.lineSequence().filter { it.startsWith("setup-restart-barrier-probe:") }.forEach(::println)
            } finally {
                if (process.isAlive) {
                    process.destroyForcibly()
                    assertTrue(process.waitFor(5, TimeUnit.SECONDS))
                }
            }
        }
    }

    private fun setupRestartPermit(boundary: LinuxBubblewrapBoundary): AcpSetupRestartPermit =
        boundary.javaClass.getDeclaredField("setupRestart").apply { isAccessible = true }.get(boundary) as AcpSetupRestartPermit

    private fun runSetupRestartBarrierProbe(base: Path) {
        val runtime = Files.createDirectories(base.resolve("runtime"))
        Files.writeString(runtime.resolve("a"), "alpha-runtime-content")
        val limits = AcpRuntimeClosureLimits(64, 1024 * 1024, 8)
        val expected = calculateAcpRuntimeManifestSha256(runtime, limits) {}
        val boundaryKt = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
        val scopes = boundaryKt.getDeclaredField("ACTIVE_MANIFEST_SCOPES").apply { isAccessible = true }.get(null) as Set<*>
        val observer = boundaryKt.getDeclaredField("privateControlTransactionObserver").apply { isAccessible = true }
        val phase = Class.forName("decompengine.acp.RuntimePrivateControlScope\$MountEventPhase").enumConstants
            .single { (it as Enum<*>).name == "CHECKPOINT" }
        val boundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        try {
            val permit = setupRestartPermit(boundary)
            val order = AtomicInteger()
            val restartedAttemptFinished = AtomicInteger()
            val authorized = AtomicInteger()
            val atDecision = java.util.concurrent.CountDownLatch(1)
            val atBarrier = AtomicBoolean(false)
            var injected = false
            var paused = false
            var restarted: Result<String>? = null
            fun inScope() = Thread.currentThread().stackTrace.any { it.className.startsWith("decompengine.acp.RuntimePrivateControlScope") }
            val setup = Thread {
                restarted = runCatching {
                    buildRuntimeManifest(runtime, limits, emptySet(), cancellationCheck = {
                        val frames = Thread.currentThread().stackTrace
                        if (!injected && frames.any { it.methodName == "checkpointLocked" } &&
                            frames.none { it.className == "decompengine.acp.RuntimePrivateControlScope\$Companion" }) {
                            injected = true
                            // The existing fixed-observation seam latches exactly this scope's own event.
                            val scope = scopes.single { candidate ->
                                val root = candidate!!.javaClass.getDeclaredField("root").apply { isAccessible = true }.get(candidate)
                                root.javaClass.getDeclaredMethod("getNamespacePath").invoke(root) == runtime
                            }!!
                            val check = scope.javaClass.getDeclaredField("mountEventCheck").apply { isAccessible = true }.get(scope)
                            runCatching {
                                invokePrivate(check, check.javaClass.getDeclaredMethod("requireObservation",
                                    java.lang.Long.TYPE, phase.javaClass), (1L shl 32) or 10L, phase)
                            }
                        } else if (injected && !paused && !inScope()) {
                            // The restart loop has taken its hold and now pauses at its decision.
                            paused = true
                            atDecision.countDown()
                            val deadline = System.nanoTime() + Duration.ofSeconds(45).toNanos()
                            while (!atBarrier.get() && authorized.get() == 0 && System.nanoTime() < deadline) Thread.sleep(5)
                        }
                    }, restart = permit).manifestSha256
                }
            }
            observer.set(null, { stage: PrivateControlTransactionStage ->
                if (stage == PrivateControlTransactionStage.AFTER_MANIFEST_DETACH && Thread.currentThread() === setup && paused) {
                    restartedAttemptFinished.compareAndSet(0, order.incrementAndGet())
                }
            })
            try {
                setup.start()
                assertTrue(atDecision.await(30, TimeUnit.SECONDS), "the setup attempt never reached its restart decision")
                val process = boundary.launch(probeLaunch(listOf("netns")), true, {
                    if (Thread.currentThread().stackTrace.any { it.methodName == "revokeSetupRestarts" }) atBarrier.set(true)
                }) { authorized.compareAndSet(0, order.incrementAndGet()) }
                assertTrue(process.process.waitFor(8, TimeUnit.SECONDS), "sandbox probe timed out")
                process.awaitCleanup(Duration.ofSeconds(5))
                setup.join(30_000)
                assertFalse(setup.isAlive)
            } finally {
                observer.set(null, null)
            }
            assertEquals(expected, requireNotNull(restarted).getOrThrow())
            assertTrue(atBarrier.get(), "authorization must wait at the restart barrier")
            assertEquals(1, restartedAttemptFinished.get(), "the restarted attempt finishes first")
            assertEquals(2, authorized.get(), "authorization follows the complete restarted attempt")
            assertEquals(null, permit.holdBeforeUntrustedExecution(), "no restart may begin after authorization")
            println("setup-restart-barrier-probe: restartedAttemptBeforeAuthorization=true revokedAfter=true")

            // Once authorization has begun, a refused setup attempt in this boundary is final.
            var lateInjected = false
            val late = assertFailsWith<IOException> {
                buildRuntimeManifest(runtime, limits, emptySet(), cancellationCheck = {
                    val frames = Thread.currentThread().stackTrace
                    if (!lateInjected && frames.any { it.methodName == "checkpointLocked" } &&
                        frames.none { it.className == "decompengine.acp.RuntimePrivateControlScope\$Companion" }) {
                        lateInjected = true
                        val scope = scopes.single()!!
                        val check = scope.javaClass.getDeclaredField("mountEventCheck").apply { isAccessible = true }.get(scope)
                        runCatching {
                            invokePrivate(check, check.javaClass.getDeclaredMethod("requireObservation",
                                java.lang.Long.TYPE, phase.javaClass), (1L shl 32) or 10L, phase)
                        }
                    }
                }, restart = permit)
            }
            assertEquals("host mounts changed during runtime manifest", late.message)
            println("setup-restart-barrier-probe: postAuthorizationRefusalFinal=true")
        } finally {
            boundary.close()
        }
        runStuckSetupRestartDrainProbe(runtime, limits, expected, scopes, phase)
        runLateGrantReleaseProbe(runtime, limits, expected, scopes, phase)
        println("setup-restart-barrier-probe: all controls passed")
    }

    /** A grant released after the drain deadline, before the waiter rechecks, never lets the expired launch authorize. */
    private fun runLateGrantReleaseProbe(
        runtime: Path,
        limits: AcpRuntimeClosureLimits,
        expected: String,
        scopes: Set<*>,
        phase: Any,
    ) {
        val before = controlDirectories()
        val units = mutableListOf<String>()
        val scopeIdentities = mutableListOf<AcpSandboxScopeIdentity>()
        val drainObserver = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
            .getDeclaredField("setupRestartDrainObserver").apply { isAccessible = true }
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = unitObserver(units),
            scopeObserver = AcpSandboxScopeObserver { identity -> scopeIdentities.add(identity) },
        )
        try {
            val permit = setupRestartPermit(boundary)
            val stuck = java.util.concurrent.CountDownLatch(1)
            val unstick = java.util.concurrent.CountDownLatch(1)
            var injected = false
            var restarted: Result<String>? = null
            val setup = Thread {
                restarted = runCatching {
                    buildRuntimeManifest(runtime, limits, emptySet(), cancellationCheck = {
                        val frames = Thread.currentThread().stackTrace
                        val inScope = frames.any { it.className.startsWith("decompengine.acp.RuntimePrivateControlScope") }
                        if (!injected && frames.any { it.methodName == "checkpointLocked" } &&
                            frames.none { it.className == "decompengine.acp.RuntimePrivateControlScope\$Companion" }) {
                            injected = true
                            val scope = scopes.single { candidate ->
                                val root = candidate!!.javaClass.getDeclaredField("root").apply { isAccessible = true }.get(candidate)
                                root.javaClass.getDeclaredMethod("getNamespacePath").invoke(root) == runtime
                            }!!
                            val check = scope.javaClass.getDeclaredField("mountEventCheck").apply { isAccessible = true }.get(scope)
                            runCatching {
                                invokePrivate(check, check.javaClass.getDeclaredMethod("requireObservation",
                                    java.lang.Long.TYPE, phase.javaClass), (1L shl 32) or 10L, phase)
                            }
                        } else if (injected && stuck.count > 0 && !inScope &&
                            frames.any { it.className.startsWith("java.util.stream.") }) {
                            stuck.countDown()
                            unstick.await(60, TimeUnit.SECONDS)
                        }
                    }, restart = permit).manifestSha256
                }
            }
            val deadline = java.util.concurrent.atomic.AtomicLong(0L)
            var releasedAfterExpiry = false
            var authorizations = 0
            var outcome: Result<AcpSandboxedProcess>? = null
            drainObserver.set(null, { observed: Long -> deadline.set(observed) })
            try {
                setup.start()
                assertTrue(stuck.await(30, TimeUnit.SECONDS), "the restarted attempt never reached its walk")
                val launching = Thread {
                    outcome = runCatching {
                        boundary.launch(probeLaunch(listOf("netns")), true, {
                            // Seam: the waiter's checkpoint runs outside the drain lock. Release the last
                            // grant after expiry, before the waiter takes the lock again.
                            val drainDeadline = deadline.get()
                            if (!releasedAfterExpiry && drainDeadline != 0L &&
                                Thread.currentThread().stackTrace.any { it.methodName == "revokeSetupRestarts" } &&
                                System.nanoTime() - drainDeadline >= 0L) {
                                releasedAfterExpiry = true
                                unstick.countDown()
                                setup.join(30_000)
                                assertFalse(setup.isAlive, "the restarted attempt must release its grant")
                            }
                        }) { authorizations++ }
                    }
                }
                launching.start()
                launching.join(Duration.ofSeconds(40).toMillis())
                assertFalse(launching.isAlive, "the expired launch must finish")
            } finally {
                drainObserver.set(null, null)
                unstick.countDown()
                setup.join(30_000)
            }
            // An unexpectedly authorized target is reaped first, so its cleanup cannot mask the assertion.
            requireNotNull(outcome).getOrNull()?.let { process ->
                process.process.waitFor(8, TimeUnit.SECONDS)
                process.awaitCleanup(Duration.ofSeconds(5))
            }
            assertTrue(releasedAfterExpiry, "the seam must release the grant after the drain deadline")
            val failure = requireNotNull(outcome).exceptionOrNull()
            assertEquals("restarted sandbox setup did not finish before authorization", failure?.message, failure.toString())
            assertEquals(0, authorizations, "an expired drain must never authorize, even once the grant is gone")
            assertTrue(boundary.evidence(null).launches.isEmpty())
            units.forEach(::assertUnitAbsent)
            scopeIdentities.forEach { assertFalse(Files.exists(it.cgroupPath, LinkOption.NOFOLLOW_LINKS)) }
            assertEquals(expected, requireNotNull(restarted).getOrThrow())
            println("setup-restart-barrier-probe: lateGrantReleaseAfterExpiryRefused=true authorizations=0")
        } finally {
            boundary.close()
        }
        assertBoundaryResidueAbsent(before, units, scopeIdentities)
    }

    /** A restarted attempt stuck in I/O cannot hold authorization past its own bound, even with a no-op checkpoint. */
    private fun runStuckSetupRestartDrainProbe(
        runtime: Path,
        limits: AcpRuntimeClosureLimits,
        expected: String,
        scopes: Set<*>,
        phase: Any,
    ) {
        val before = controlDirectories()
        val units = mutableListOf<String>()
        val scopeIdentities = mutableListOf<AcpSandboxScopeIdentity>()
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = unitObserver(units),
            scopeObserver = AcpSandboxScopeObserver { identity -> scopeIdentities.add(identity) },
        )
        try {
            val permit = setupRestartPermit(boundary)
            val launch = probeLaunch(listOf("netns"))
            val bound = minOf(Duration.ofSeconds(10), launch.maximumWallDuration)
            val stuck = java.util.concurrent.CountDownLatch(1)
            val unstick = java.util.concurrent.CountDownLatch(1)
            var injected = false
            var restarted: Result<String>? = null
            val setup = Thread {
                restarted = runCatching {
                    buildRuntimeManifest(runtime, limits, emptySet(), cancellationCheck = {
                        val frames = Thread.currentThread().stackTrace
                        val inScope = frames.any { it.className.startsWith("decompengine.acp.RuntimePrivateControlScope") }
                        if (!injected && frames.any { it.methodName == "checkpointLocked" } &&
                            frames.none { it.className == "decompengine.acp.RuntimePrivateControlScope\$Companion" }) {
                            injected = true
                            val scope = scopes.single { candidate ->
                                val root = candidate!!.javaClass.getDeclaredField("root").apply { isAccessible = true }.get(candidate)
                                root.javaClass.getDeclaredMethod("getNamespacePath").invoke(root) == runtime
                            }!!
                            val check = scope.javaClass.getDeclaredField("mountEventCheck").apply { isAccessible = true }.get(scope)
                            runCatching {
                                invokePrivate(check, check.javaClass.getDeclaredMethod("requireObservation",
                                    java.lang.Long.TYPE, phase.javaClass), (1L shl 32) or 10L, phase)
                            }
                        } else if (injected && stuck.count > 0 && !inScope &&
                            frames.any { it.className.startsWith("java.util.stream.") }) {
                            // The restarted attempt now holds its grant and blocks inside its walk.
                            stuck.countDown()
                            unstick.await(60, TimeUnit.SECONDS)
                        }
                    }, restart = permit).manifestSha256
                }
            }
            var authorized = false
            var outcome: Result<AcpSandboxedProcess>? = null
            var drainObserved = 0L
            var finishedAt = 0L
            try {
                setup.start()
                assertTrue(stuck.await(30, TimeUnit.SECONDS), "the restarted attempt never reached its walk")
                val launching = Thread {
                    // A no-op checkpoint: only the drain's own bound may end the wait.
                    outcome = runCatching { boundary.launch(launch, true, {}) { authorized = true } }
                    finishedAt = System.nanoTime()
                }
                launching.start()
                // Admission closes when draining begins; the stuck grant is still held.
                val pollDeadline = System.nanoTime() + Duration.ofSeconds(40).toNanos()
                while (drainObserved == 0L && System.nanoTime() < pollDeadline && launching.isAlive) {
                    val grant = permit.holdBeforeUntrustedExecution()
                    if (grant == null) drainObserved = System.nanoTime() else { grant.close(); Thread.sleep(2) }
                }
                assertTrue(drainObserved != 0L, "restart admission must close as soon as authorization drains")
                launching.join(bound.plusSeconds(20).toMillis())
                assertFalse(launching.isAlive, "authorization must stop waiting at its own bound")
                assertEquals(1L, unstick.count, "the restarted attempt stayed stuck for the whole wait")
            } finally {
                unstick.countDown()
                setup.join(30_000)
            }
            requireNotNull(outcome).getOrNull()?.let { process ->
                process.process.waitFor(8, TimeUnit.SECONDS)
                process.awaitCleanup(Duration.ofSeconds(5))
            }
            val drained = Duration.ofNanos(finishedAt - drainObserved)
            val failure = requireNotNull(outcome).exceptionOrNull()
            assertEquals("restarted sandbox setup did not finish before authorization", failure?.message, failure.toString())
            assertFalse(authorized, "a launch must never authorize while a restarted attempt may run")
            assertTrue(drained >= bound.minusMillis(250), "drain ended early after $drained")
            assertTrue(drained <= bound.plusSeconds(8), "drain and cleanup exceeded the bound: $drained")
            assertTrue(boundary.evidence(null).launches.isEmpty())
            units.forEach(::assertUnitAbsent)
            scopeIdentities.forEach { assertFalse(Files.exists(it.cgroupPath, LinkOption.NOFOLLOW_LINKS)) }
            assertEquals(null, permit.holdBeforeUntrustedExecution(), "a timed-out drain never reopens restarts")
            // The grant that was already running finishes normally; nothing it computed is authorized.
            assertEquals(expected, requireNotNull(restarted).getOrThrow())
            println("setup-restart-barrier-probe: stuckRestartDrainBoundMillis=${bound.toMillis()} " +
                "drainAndCleanupMillis=${drained.toMillis()} admissionClosed=true neverAuthorized=true")
        } finally {
            boundary.close()
        }
        assertBoundaryResidueAbsent(before, units, scopeIdentities)
    }

    @Test
    fun `preparation and policy validation abort inside authenticated runtime work without residue`() {
        requireLiveHost()
        val before = controlDirectories()
        val preparationCheckpoint = AtomicBoolean(false)
        assertFailsWith<IOException> {
            LinuxBubblewrapBoundary.prepare(
                liveConfiguration(),
                cancellationCheck = {
                    if (Thread.currentThread().stackTrace.any { it.methodName == "copyRuntimeNode" } &&
                        preparationCheckpoint.compareAndSet(false, true)
                    ) throw IOException("injected preparation cancellation")
                },
            )
        }
        assertTrue(preparationCheckpoint.get(), "preparation must checkpoint inside snapshot copying")
        assertEquals(before, controlDirectories())

        val validationSource = createTempDirectory("acp-validation-cancel-").toAbsolutePath().normalize()
        Files.write(validationSource.resolve("payload"), ByteArray(1024 * 1024) { 0x41 })
        val mount = AcpSandboxReadOnlyMount(
            validationSource,
            Path.of("/decomp-acp-test-validation"),
            calculateAcpRuntimeManifestSha256(validationSource),
        )
        val boundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        val validationCheckpoint = AtomicBoolean(false)
        try {
            assertFailsWith<IOException> {
                boundary.validateReadOnlyMounts(mounts = listOf(mount)) {
                    if (Thread.currentThread().stackTrace.any { it.methodName == "copyRuntimeNode" } &&
                        validationCheckpoint.compareAndSet(false, true)
                    ) throw IOException("injected validation deadline")
                }
            }
            assertTrue(validationCheckpoint.get(), "policy validation must checkpoint inside snapshot copying")
        } finally {
            boundary.close()
            Files.deleteIfExists(validationSource.resolve("payload"))
            Files.deleteIfExists(validationSource)
        }
        assertEquals(before, controlDirectories())

        val revalidationCheckpoint = AtomicBoolean(false)
        val commandObserved = AtomicBoolean(false)
        val startHookReached = AtomicBoolean(false)
        val revalidationUnits = mutableListOf<String>()
        val revalidationScopes = mutableListOf<AcpSandboxScopeIdentity>()
        val recordUnit = unitObserver(revalidationUnits)
        val revalidationBoundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = AcpSandboxCommandObserver { command ->
                commandObserved.set(true)
                recordUnit.beforeStart(command)
            },
            launchHook = AcpSandboxLaunchHook { stage ->
                if (stage == AcpSandboxLaunchStage.BEFORE_SCOPE_START) startHookReached.set(true)
            },
            scopeObserver = AcpSandboxScopeObserver { revalidationScopes.add(it) },
        )
        val revalidationFailure = IOException("injected launch mount revalidation deadline")
        try {
            val failure = assertFailsWith<IOException> {
                revalidationBoundary.launch(probeLaunch(listOf("netns")), true) {
                    val stack = Thread.currentThread().stackTrace
                    if (stack.none { it.methodName == "requireBoundaryUnchanged" } &&
                        stack.any { it.className == "decompengine.acp.PinnedReadOnlyMount" && it.methodName == "requireUnchanged" } &&
                        revalidationCheckpoint.compareAndSet(false, true)
                    ) throw revalidationFailure
                }
            }
            assertTrue(failure === revalidationFailure, "launch cleanup must preserve the injected primary")
            assertTrue(revalidationCheckpoint.get(), "launch mounts must be revalidated before command construction")
            assertFalse(commandObserved.get(), "mount revalidation must precede the command observer")
            assertFalse(startHookReached.get(), "mount revalidation must precede scope start")
            assertTrue(revalidationUnits.isEmpty())
            assertTrue(revalidationScopes.isEmpty())
            assertTrue(revalidationBoundary.evidence(null).launches.isEmpty())
        } finally {
            revalidationBoundary.close()
        }
        assertBoundaryResidueAbsent(before, revalidationUnits, revalidationScopes)

        val launchBoundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        val nprocCheckpoint = AtomicBoolean(false)
        try {
            assertFailsWith<IOException> {
                launchBoundary.launch(probeLaunch(listOf("netns")), true) {
                    if (Thread.currentThread().stackTrace.any { it.methodName == "nprocBackstop" } &&
                        nprocCheckpoint.compareAndSet(false, true)
                    ) throw IOException("injected pre-start deadline")
                }
            }
            assertTrue(nprocCheckpoint.get(), "the /proc task scan must checkpoint before scope start")
            assertTrue(launchBoundary.evidence(null).launches.isEmpty())
        } finally {
            launchBoundary.close()
        }
        assertEquals(before, controlDirectories())

        val environmentBoundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        val environmentCheckpoint = AtomicBoolean(false)
        val largeEnvironment = (0 until 256).associate { index ->
            "VALUE_$index" to "v".repeat(2048)
        }
        try {
            assertFailsWith<IOException> {
                environmentBoundary.launch(
                    probeLaunch(listOf("netns")).copy(environment = largeEnvironment),
                    true,
                ) {
                    if (Thread.currentThread().stackTrace.any {
                            it.methodName == "canonicalSandboxEnvironment"
                        } && environmentCheckpoint.compareAndSet(false, true)
                    ) throw IOException("injected environment canonicalization deadline")
                }
            }
            assertTrue(environmentCheckpoint.get(), "environment encoding must checkpoint before scope start")
            assertTrue(environmentBoundary.evidence(null).launches.isEmpty())
        } finally {
            environmentBoundary.close()
        }
        assertEquals(before, controlDirectories())

        val commandBoundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        val commandCheckpoints = AtomicInteger()
        try {
            assertFailsWith<IOException> {
                commandBoundary.launch(
                    probeLaunch(listOf("netns")).copy(
                        emptyDirectories = (0 until 200).map { Path.of("/workspace/anchor-$it/child") },
                    ),
                    true,
                ) {
                    if (Thread.currentThread().stackTrace.any { it.methodName == "buildBubblewrapCommand" } &&
                        commandCheckpoints.incrementAndGet() >= 32
                    ) throw IOException("injected command-construction deadline")
                }
            }
            assertTrue(commandCheckpoints.get() >= 32, "multi-entry command construction must checkpoint")
            assertTrue(commandBoundary.evidence(null).launches.isEmpty())
        } finally {
            commandBoundary.close()
        }
        assertEquals(before, controlDirectories())
    }

    @Test
    fun `stale pidfd cannot signal a later process`() {
        if (System.getProperty("os.name") != "Linux") {
            assertFailsWith<IOException> { LinuxFilesystemSyscalls.requirePidfdSupported() }
            return
        }
        LinuxFilesystemSyscalls.requirePidfdSupported()
        val exited = ProcessBuilder("/usr/bin/sleep", "30").start()
        val handle = LinuxFilesystemSyscalls.openProcessHandle(exited.pid())
        val survivor = ProcessBuilder("/usr/bin/sleep", "30").start()
        try {
            assertTrue(LinuxFilesystemSyscalls.processExists(handle))
            exited.destroyForcibly()
            assertTrue(exited.waitFor(3, TimeUnit.SECONDS))
            assertFalse(LinuxFilesystemSyscalls.processExists(handle))
            assertFalse(LinuxFilesystemSyscalls.killProcess(handle))
            assertTrue(survivor.isAlive, "a stale process handle must not signal another process")
        } finally {
            handle.close()
            survivor.destroyForcibly()
            survivor.waitFor(3, TimeUnit.SECONDS)
        }
    }

    @Test
    fun `restored path ABA and post-attestation target mutation never execute the target`() {
        requireLiveHost()
        runTargetPathAba()
        runEnvironmentPathAba()
        runStagingPathAba()
        runTargetContentMutation()
    }

    @Test
    fun `cgroup and pinned cleanup kill process trees surface proof faults and never delete ABA replacements`() {
        requireLiveHost()
        val scopeSignalFailure = AtomicBoolean(false)
        val rootSignalAttempted = AtomicBoolean(false)
        val fallbackBoundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            cleanupHook = AcpSandboxCleanupHook { stage ->
                when (stage) {
                    AcpSandboxCleanupStage.SCOPE_SIGNAL -> if (scopeSignalFailure.compareAndSet(false, true)) {
                        throw IOException("injected scope control failure")
                    }
                    AcpSandboxCleanupStage.ROOT_PROCESS_SIGNAL -> rootSignalAttempted.set(true)
                    else -> Unit
                }
            },
        )
        try {
            val gated = fallbackBoundary.launch(probeLaunch(listOf("terminal-sleep")), true) {}
            assertFailsWith<IOException> { gated.destroyForcibly() }
            assertTrue(rootSignalAttempted.get(), "scope failure must not skip the exact pidfd signal")
            assertTrue(gated.process.waitFor(5, TimeUnit.SECONDS))
            gated.awaitCleanup(Duration.ofSeconds(5))
        } finally {
            fallbackBoundary.close()
        }

        val boundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        lateinit var scope: AcpSandboxScopeIdentity
        try {
            val escaped = boundary.launch(probeLaunch(listOf("escape")), true) {}
            scope = escaped.scopeIdentity
            assertTrue(escaped.process.inputStream.bufferedReader().readLine().isNotBlank())
            escaped.destroyForcibly()
            escaped.awaitCleanup(Duration.ofSeconds(5))
            assertFalse(Files.exists(scope.cgroupPath, LinkOption.NOFOLLOW_LINKS))
            assertUnitAbsent(scope.unitName)
        } finally {
            boundary.close()
        }
        val injected = AtomicBoolean(false)
        val cleanupBoundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            cleanupHook = AcpSandboxCleanupHook { stage ->
                if (stage == AcpSandboxCleanupStage.RUNTIME_SNAPSHOTS && injected.compareAndSet(false, true)) {
                    throw IOException("injected cleanup proof failure")
                }
            },
        )
        val cleaned = cleanupBoundary.launch(probeLaunch(listOf("netns")), true) {}
        assertTrue(cleaned.process.waitFor(5, TimeUnit.SECONDS))
        assertFailsWith<AcpCleanupProofFailure> { cleaned.awaitCleanup(Duration.ofSeconds(5)) }
        assertFailsWith<AcpCleanupProofFailure> { cleanupBoundary.close() }
        assertFailsWith<AcpCleanupProofFailure> { cleanupBoundary.close() }

        val runtimeSource = AtomicReference<Path?>()
        val abaBoundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = runtimeSourceObserver(runtimeSource),
        )
        launchAndAwait(abaBoundary, listOf("netns"))
        val control = requireNotNull(runtimeSource.get()).parent.parent
        val originalHolding = control.parent.resolve(".decomp-acp-original-${UUID.randomUUID()}")
        val replacementHolding = control.parent.resolve(".decomp-acp-replacement-${UUID.randomUUID()}")
        Files.move(control, originalHolding)
        Files.createDirectory(control)
        val marker = control.resolve("replacement-marker").also { it.writeText("preserve") }
        assertFailsWith<AcpCleanupProofFailure> { abaBoundary.close() }
        assertTrue(Files.isRegularFile(marker))
        Files.move(control, replacementHolding)
        Files.move(originalHolding, control)
        assertFailsWith<AcpCleanupProofFailure> { abaBoundary.close() }
        assertFalse(Files.exists(control))
        assertEquals("preserve", Files.readString(replacementHolding.resolve("replacement-marker")))
        Files.delete(replacementHolding.resolve("replacement-marker"))
        Files.delete(replacementHolding)
    }

    @Test
    fun `quota backed staging contains many entries sparse files and a background writer`() {
        requireLiveHost()
        val mountText = System.getenv("DECOMP_TEST_ACP_QUOTA_TMPFS")
        AcpLiveContractHost.requireCapability(
            !mountText.isNullOrBlank(),
            { "set DECOMP_TEST_ACP_QUOTA_TMPFS to an empty user-owned 0700 dedicated tmpfs with finite size,nr_inodes" },
        )
        val staging = AcpWorkflowStagingRoot.createQuotaBacked(
            "quota",
            Path.of(mountText).toAbsolutePath().normalize(),
            AcpStagingQuotaLimits(64L * 1024 * 1024, 4096),
        )
        val boundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        try {
            listOf("many-files", "many-dirs").forEach { mode ->
                launchAndAwait(listOf(mode, staging.path.toString(), "100000"), boundary, staging)
                clearStaging(staging.path)
            }
            launchAndAwait(
                listOf("sparse", staging.path.toString(), (128L * 1024 * 1024).toString()),
                boundary,
                staging,
            )
            clearStaging(staging.path)
            val background = boundary.launch(
                probeLaunch(listOf("background-writer", staging.path.toString()), staging = staging),
                true,
            ) {}
            val backgroundScope = background.scopeIdentity
            assertTrue(background.process.inputStream.bufferedReader().readLine().isNotBlank())
            background.destroyForcibly()
            background.awaitCleanup(Duration.ofSeconds(5))
            assertFalse(Files.exists(backgroundScope.cgroupPath, LinkOption.NOFOLLOW_LINKS))
            assertUnitAbsent(backgroundScope.unitName)
            staging.requireCurrentIdentity()
        } finally {
            boundary.close()
            clearStaging(staging.path)
            Files.deleteIfExists(staging.path)
        }
    }

    @Test
    fun `helper controls loader roots and request code stay unavailable before authorization`() {
        val staging = AcpWorkflowStagingRoot.createReadOnly(
            "stage",
            createTempDirectory("acp-helper-policy-").toAbsolutePath().normalize(),
        )
        listOf("LD_PRELOAD", "BASH_ENV", "ENV", "GCONV_PATH", "LOCPATH", "SHLVL").forEach { name ->
            assertFailsWith<IllegalArgumentException> {
                AcpTerminalCommandRule(
                    AcpSandboxReadOnlyMount(Path.of("/usr/bin/true")),
                    emptyList(),
                    staging.path,
                    mapOf(name to "untrusted"),
                )
            }
        }
        assertFailsWith<IllegalArgumentException> {
            AcpSandboxReadOnlyMount(
                Path.of("/usr/bin/true"),
                ACP_INTERNAL_SANDBOX_ROOT.resolve("gate-helper"),
            )
        }
        requireLiveHost()
        val injected = createTempDirectory("acp-loader-control-").resolve("ld.so.preload")
            .also { it.writeText("untrusted") }
        val boundary = LinuxBubblewrapBoundary.prepare(liveConfiguration())
        try {
            val base = probeLaunch(listOf("netns"))
            listOf(
                Path.of("/etc/ld.so.preload"),
                Path.of("/etc/ld.so.cache"),
                Path.of("/lib/x86_64-linux-gnu/glibc-hwcaps/decomp-rogue.so"),
                Path.of("/etc"),
            ).forEach { destination ->
                val launch = base.copy(
                    readOnlyMounts = base.readOnlyMounts + AcpSandboxReadOnlyMount(
                        injected,
                        destination,
                        calculateAcpRuntimeManifestSha256(injected),
                    ),
                )
                assertFailsWith<IOException>(destination.toString()) { boundary.launch(launch, true) {} }
            }
            assertTrue(boundary.evidence(null).launches.isEmpty())
        } finally {
            boundary.close()
        }
    }

    private fun runTargetPathAba() {
        val source = AtomicReference<Path?>()
        val scope = AtomicReference<AcpSandboxScopeIdentity?>()
        val restored = AtomicBoolean(false)
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = runtimeSourceObserver(source),
            scopeObserver = AcpSandboxScopeObserver(scope::set),
            launchHook = AcpSandboxLaunchHook { stage ->
                when (stage) {
                    AcpSandboxLaunchStage.BEFORE_SCOPE_START -> {
                        val runtime = requireNotNull(source.get())
                        val parent = runtime.parent
                        val authorized = parent.resolve("authorized")
                        Files.setPosixFilePermissions(parent, OWNER_ONLY)
                        val mode = Files.getPosixFilePermissions(runtime)
                        Files.move(runtime, authorized)
                        Files.copy(PROBE, runtime)
                        Files.setPosixFilePermissions(runtime, mode)
                    }
                    AcpSandboxLaunchStage.AFTER_SCOPE_ATTACHED_BEFORE_SETUP_ATTESTATION -> {
                        val runtime = requireNotNull(source.get())
                        val parent = runtime.parent
                        val authorized = parent.resolve("authorized")
                        val rogue = parent.resolve("rogue")
                        waitForGateHelper(requireNotNull(scope.get()))
                        Files.move(runtime, rogue)
                        Files.move(authorized, runtime)
                        Files.setPosixFilePermissions(parent, OWNER_READ_EXECUTE)
                        restored.set(true)
                    }
                    else -> Unit
                }
            },
        )
        try {
            assertFailsWith<IOException> { boundary.launch(probeLaunch(listOf("netns")), true) {} }
            assertTrue(restored.get())
            assertTrue(boundary.evidence(null).launches.isEmpty())
        } finally {
            boundary.close()
        }
    }

    private fun runEnvironmentPathAba() {
        val source = AtomicReference<Path?>()
        val scope = AtomicReference<AcpSandboxScopeIdentity?>()
        val restored = AtomicBoolean(false)
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = AcpSandboxCommandObserver { command ->
                command.firstOrNull { it.contains(".decomp-acp-environment-") }?.let { source.set(Path.of(it)) }
            },
            scopeObserver = AcpSandboxScopeObserver(scope::set),
            launchHook = AcpSandboxLaunchHook { stage ->
                when (stage) {
                    AcpSandboxLaunchStage.BEFORE_SCOPE_START -> {
                        val environment = requireNotNull(source.get())
                        val authorized = environment.parent.resolve("authorized-environment")
                        Files.move(environment, authorized)
                        Files.write(environment, "PUBLIC_VALUE=rogue\u0000".toByteArray())
                        Files.setPosixFilePermissions(environment, OWNER_READ_WRITE)
                    }
                    AcpSandboxLaunchStage.AFTER_SCOPE_ATTACHED_BEFORE_SETUP_ATTESTATION -> {
                        val environment = requireNotNull(source.get())
                        val authorized = environment.parent.resolve("authorized-environment")
                        val rogue = environment.parent.resolve("rogue-environment")
                        waitForGateHelper(requireNotNull(scope.get()))
                        Files.move(environment, rogue)
                        Files.move(authorized, environment)
                        restored.set(true)
                    }
                    else -> Unit
                }
            },
        )
        try {
            val launch = probeLaunch(listOf("netns")).copy(environment = mapOf("PUBLIC_VALUE" to "safe"))
            assertFailsWith<IOException> { boundary.launch(launch, true) {} }
            assertTrue(restored.get())
            assertTrue(boundary.evidence(null).launches.isEmpty())
        } finally {
            boundary.close()
        }
    }

    private fun runStagingPathAba() {
        val parent = createTempDirectory("acp-staging-aba-").toAbsolutePath().normalize()
        val staging = AcpWorkflowStagingRoot.createReadOnly("stage", parent)
        val authorized = parent.resolve("authorized")
        val rogue = parent.resolve("rogue")
        val scope = AtomicReference<AcpSandboxScopeIdentity?>()
        val restored = AtomicBoolean(false)
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            scopeObserver = AcpSandboxScopeObserver(scope::set),
            launchHook = AcpSandboxLaunchHook { stage ->
                when (stage) {
                    AcpSandboxLaunchStage.BEFORE_SCOPE_START -> {
                        Files.move(staging.path, authorized)
                        Files.createDirectory(staging.path)
                        Files.setPosixFilePermissions(staging.path, OWNER_ONLY)
                    }
                    AcpSandboxLaunchStage.AFTER_SCOPE_ATTACHED_BEFORE_SETUP_ATTESTATION -> {
                        waitForGateHelper(requireNotNull(scope.get()))
                        Files.move(staging.path, rogue)
                        Files.move(authorized, staging.path)
                        restored.set(true)
                    }
                    else -> Unit
                }
            },
        )
        try {
            val launch = probeLaunch(listOf("netns")).copy(
                stagingRoots = listOf(AcpSandboxRootGrant(staging, AcpSandboxRootMode.READ_ONLY)),
            )
            assertFailsWith<IOException> { boundary.launch(launch, true) {} }
            assertTrue(restored.get())
            staging.requireCurrentIdentity()
        } finally {
            boundary.close()
            Files.deleteIfExists(rogue)
        }
    }

    private fun runTargetContentMutation() {
        val source = AtomicReference<Path?>()
        val mutated = AtomicBoolean(false)
        val boundary = LinuxBubblewrapBoundary.prepare(
            liveConfiguration(),
            observer = runtimeSourceObserver(source),
            launchHook = AcpSandboxLaunchHook { stage ->
                if (stage == AcpSandboxLaunchStage.AFTER_SETUP_BIND_ATTESTATION_BEFORE_RELEASE) {
                    val runtime = requireNotNull(source.get())
                    val mode = Files.getPosixFilePermissions(runtime)
                    Files.setPosixFilePermissions(runtime, OWNER_EXECUTABLE)
                    Files.write(
                        runtime,
                        ByteArray(4096) { 0x5a.toByte() },
                        StandardOpenOption.TRUNCATE_EXISTING,
                        StandardOpenOption.WRITE,
                    )
                    Files.setPosixFilePermissions(runtime, mode)
                    mutated.set(true)
                }
            },
        )
        try {
            val failure = assertFailsWith<IOException> { boundary.launch(probeLaunch(listOf("netns")), true) {} }
            val mutationObserved = mutated.get()
            assertTrue(mutationObserved, if (mutationObserved) null else targetMutationFailureContext(failure))
            assertTrue(boundary.evidence(null).launches.isEmpty())
        } finally {
            boundary.close()
        }
    }

    private fun runDirectGate(
        environment: ByteArray,
        input: ByteArray,
        target: Path = PROBE,
        targetArguments: List<String> = listOf("gate-protocol"),
        bootstrapEnvironment: Map<String, String> = emptyMap(),
        stdinDispositionArgument: String = AcpSandboxStdinDisposition.INHERITED_PIPE.protocolArgument,
    ): Pair<Int, String> {
        val directory = createTempDirectory("acp-direct-gate-").toAbsolutePath().normalize()
        val environmentPath = directory.resolve("environment")
        Files.write(environmentPath, environment)
        Files.setPosixFilePermissions(environmentPath, OWNER_READ_WRITE)
        val process = ProcessBuilder(
            listOf(
                GATE_HELPER.toString(),
                stdinDispositionArgument,
                environmentPath.toString(),
                target.toString(),
            ) + targetArguments,
        ).redirectErrorStream(true).also {
            it.environment().clear()
            it.environment().putAll(bootstrapEnvironment)
        }.start()
        val deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos()
        while (System.nanoTime() < deadline && !Files.exists(Path.of("/proc/${process.pid()}/fd/4"))) {
            if (!process.isAlive) break
            Thread.sleep(10)
        }
        Files.deleteIfExists(environmentPath)
        try {
            if (input.isNotEmpty()) process.outputStream.write(input)
        } catch (_: IOException) {
            // A rejected bootstrap environment can close stdin before the test supplies a token.
        }
        try {
            process.outputStream.close()
        } catch (_: IOException) {
            // The rejected helper may already have closed the pipe.
        }
        assertTrue(process.waitFor(5, TimeUnit.SECONDS), "static helper direct probe timed out")
        val output = process.inputStream.readAllBytes().toString(Charsets.UTF_8)
        Files.deleteIfExists(environmentPath)
        Files.deleteIfExists(directory)
        return process.exitValue() to output
    }

    private fun launchAndAwait(
        boundary: LinuxBubblewrapBoundary,
        arguments: List<String>,
        emptyDirectories: List<Path> = emptyList(),
        staging: AcpWorkflowStagingRoot? = null,
        captureOutput: Boolean = false,
    ): String {
        val process = boundary.launch(probeLaunch(arguments, emptyDirectories, staging), true) {}
        assertTrue(process.process.waitFor(8, TimeUnit.SECONDS), "sandbox probe timed out")
        val output = if (captureOutput) process.process.inputStream.readAllBytes().toString(Charsets.UTF_8) else ""
        assertEquals(0, process.process.exitValue(), output)
        process.awaitCleanup(Duration.ofSeconds(5))
        return output
    }

    private fun launchAndAwait(
        arguments: List<String>,
        boundary: LinuxBubblewrapBoundary,
        staging: AcpWorkflowStagingRoot,
    ): String = launchAndAwait(boundary, arguments, staging = staging)

    private fun probeLaunch(
        arguments: List<String>,
        emptyDirectories: List<Path> = emptyList(),
        staging: AcpWorkflowStagingRoot? = null,
    ): AcpSandboxLaunch = AcpSandboxLaunch(
        command = listOf(PROBE_DESTINATION.toString()) + arguments,
        environment = emptyMap(),
        workingDirectory = Path.of("/tmp"),
        resourceLimits = TEST_LIMITS,
        maximumWallDuration = Duration.ofSeconds(5),
        readOnlyMounts = listOf(
            AcpSandboxReadOnlyMount(PROBE, PROBE_DESTINATION, calculateAcpRuntimeManifestSha256(PROBE)),
        ),
        stagingRoots = staging?.let {
            listOf(AcpSandboxRootGrant(it, AcpSandboxRootMode.READ_WRITE))
        }.orEmpty(),
        emptyDirectories = emptyDirectories,
    )

    private fun runtimeSourceObserver(result: AtomicReference<Path?>): AcpSandboxCommandObserver =
        AcpSandboxCommandObserver { command ->
            command.windowed(3).singleOrNull { window ->
                window[0] == "--ro-bind" && window[2] == PROBE_DESTINATION.toString()
            }?.get(1)?.let { result.set(Path.of(it)) }
        }

    private fun assertPrivateSnapshotLayering(command: List<String>) {
        val mountedRoots = command.windowed(3).mapNotNull { window ->
            if (window[0] != "--ro-bind") return@mapNotNull null
            val source = Path.of(window[1])
            source.takeIf {
                it.fileName?.toString() == "root" &&
                    it.parent?.fileName?.toString()?.startsWith("runtime-") == true &&
                    it.parent?.parent?.fileName?.toString()?.startsWith(".decomp-acp-control-") == true
            }
        }
        assertTrue(mountedRoots.isNotEmpty(), "live fixture should exercise private runtime snapshots")
        mountedRoots.forEach { root ->
            val containerMode = (Files.getAttribute(root.parent, "unix:mode") as Number).toInt().permissions
            val mountedMode = (Files.getAttribute(root, "unix:mode") as Number).toInt().permissions
            assertEquals(0x1c0, containerMode, "snapshot container must remain exact mode 0700")
            assertEquals(0, mountedMode and 0x92, "mounted snapshot root must be non-writable")
        }
    }

    private fun unitObserver(units: MutableList<String>): AcpSandboxCommandObserver =
        AcpSandboxCommandObserver { command ->
            command.firstOrNull { it.startsWith("--unit=") }
                ?.removePrefix("--unit=")
                ?.let(units::add)
        }

    private fun waitForGateHelper(scope: AcpSandboxScopeIdentity) {
        val deadline = System.nanoTime() + Duration.ofSeconds(3).toNanos()
        while (System.nanoTime() < deadline) {
            val found = runCatching {
                Files.readAllLines(scope.cgroupPath.resolve("cgroup.procs"))
                    .mapNotNull { it.trim().toLongOrNull() }
                    .any { pid ->
                        runCatching {
                            Files.readAllBytes(Path.of("/proc/$pid/cmdline"))
                                .toString(Charsets.UTF_8)
                                .startsWith("/decomp-acp-internal/gate-helper\u0000")
                        }.getOrDefault(false)
                    }
            }.getOrDefault(false)
            if (found) return
            Thread.sleep(10)
        }
        throw IOException("test did not observe the static helper blocked before authorization")
    }

    private fun assertBoundaryResidueAbsent(
        before: Set<Path>,
        units: Collection<String>,
        scopes: Collection<AcpSandboxScopeIdentity>,
    ) {
        assertEquals(before, controlDirectories())
        units.forEach(::assertUnitAbsent)
        scopes.forEach { assertFalse(Files.exists(it.cgroupPath, LinkOption.NOFOLLOW_LINKS)) }
    }

    private fun requireCompiledFixtures() {
        AcpLiveContractHost.requireCapability(Files.isExecutable(CC), { "static ACP fixtures require /usr/bin/cc" })
        AcpLiveContractHost.requireCapability(GATE_HELPER_RESULT.isSuccess, { "static gate helper unavailable: ${GATE_HELPER_RESULT.exceptionOrNull()}" })
        AcpLiveContractHost.requireCapability(PROBE_RESULT.isSuccess, { "static probe unavailable: ${PROBE_RESULT.exceptionOrNull()}" })
    }

    private fun requireLiveHost() {
        requireCompiledFixtures()
        val missing = SECURITY_TOOLS.filterNot(Files::isExecutable)
        AcpLiveContractHost.requireCapability(missing.isEmpty(), { "live ACP sandbox tools unavailable: $missing" })
        AcpLiveContractHost.requireCapability(Files.exists(USER_RUNTIME.resolve("bus")), { "systemd user bus is unavailable" })
        AcpLiveContractHost.requireCapability(Files.isRegularFile(Path.of("/sys/fs/cgroup/cgroup.controllers")), { "cgroup v2 is unavailable" })
    }

    private fun liveConfiguration(): AcpLinuxSandboxConfiguration = AcpLinuxSandboxConfiguration(
        bubblewrapExecutable = BWRAP,
        resourceLimiterExecutable = PRLIMIT,
        scopeSupervisorExecutable = SYSTEMD_RUN,
        scopeInspectorExecutable = SYSTEMCTL,
        environmentFdOpenerExecutable = BASH,
        sandboxGateHelperExecutable = GATE_HELPER,
        launcherRuntimeMounts = emptyList(),
        agentRuntimeMounts = emptyList(),
        systemdUserRuntimeDirectory = USER_RUNTIME,
        agentResourceLimits = TEST_LIMITS,
        expectedBubblewrapSha256 = sha256(BWRAP),
        expectedResourceLimiterSha256 = sha256(PRLIMIT),
        expectedScopeSupervisorSha256 = sha256(SYSTEMD_RUN),
        expectedScopeInspectorSha256 = sha256(SYSTEMCTL),
        expectedEnvironmentFdOpenerSha256 = sha256(BASH),
        expectedSandboxGateHelperSha256 = sha256(GATE_HELPER),
        expectedSandboxGateHelperManifestSha256 = calculateAcpRuntimeManifestSha256(GATE_HELPER),
    )

    private fun syntheticConfiguration(
        executable: Path,
        digest: String,
        agentRuntimeMounts: Collection<AcpSandboxReadOnlyMount> = emptyList(),
        ninjaCompdbRuntimeMounts: Collection<AcpSandboxReadOnlyMount> = emptyList(),
    ): AcpLinuxSandboxConfiguration =
        AcpLinuxSandboxConfiguration(
            bubblewrapExecutable = executable,
            resourceLimiterExecutable = Path.of("/definitely-absent/decomp-prlimit"),
            scopeSupervisorExecutable = Path.of("/definitely-absent/decomp-systemd-run"),
            scopeInspectorExecutable = Path.of("/definitely-absent/decomp-systemctl"),
            environmentFdOpenerExecutable = Path.of("/definitely-absent/decomp-bash"),
            sandboxGateHelperExecutable = Path.of("/definitely-absent/decomp-gate-helper"),
            launcherRuntimeMounts = emptyList(),
            agentRuntimeMounts = agentRuntimeMounts,
            systemdUserRuntimeDirectory = Path.of("/definitely-absent/decomp-runtime"),
            expectedBubblewrapSha256 = digest,
            expectedResourceLimiterSha256 = "0".repeat(64),
            expectedScopeSupervisorSha256 = "0".repeat(64),
            expectedScopeInspectorSha256 = "0".repeat(64),
            expectedEnvironmentFdOpenerSha256 = "0".repeat(64),
            expectedSandboxGateHelperSha256 = "0".repeat(64),
            expectedSandboxGateHelperManifestSha256 = "0".repeat(64),
            ninjaCompdbRuntimeMounts = ninjaCompdbRuntimeMounts,
        )

    private fun controlDirectories(): Set<Path> = Files.list(Path.of(System.getProperty("java.io.tmpdir"))).use { entries ->
        entries.filter { it.fileName.toString().startsWith(".decomp-acp-control-") }.toList().toSet()
    }

    private fun <T> withTemporaryParent(value: String?, action: () -> T): T {
        val previous = System.getProperty("java.io.tmpdir")
        try {
            if (value == null) System.clearProperty("java.io.tmpdir") else System.setProperty("java.io.tmpdir", value)
            return action()
        } finally {
            if (previous == null) System.clearProperty("java.io.tmpdir") else System.setProperty("java.io.tmpdir", previous)
        }
    }

    private fun invokeBoundaryPrivate(name: String, types: Array<Class<*>>, vararg arguments: Any?): Any? =
        invokePrivate(null, Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt").getDeclaredMethod(name, *types), *arguments)

    private fun invokePrivate(receiver: Any?, method: java.lang.reflect.Method, vararg arguments: Any?): Any? =
        try {
            method.isAccessible = true
            method.invoke(receiver, *arguments)
        } catch (failure: java.lang.reflect.InvocationTargetException) {
            throw failure.targetException
        }

    private fun assertUnitAbsent(unitName: String) {
        val process = ProcessBuilder(
            SYSTEMCTL.toString(), "--user", "show", "--property=LoadState", "--value", unitName,
        ).redirectErrorStream(true).also { builder ->
            builder.environment().clear()
            builder.environment()["XDG_RUNTIME_DIR"] = USER_RUNTIME.toString()
            builder.environment()["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=${USER_RUNTIME.resolve("bus")}"
        }.start()
        val output = process.inputStream.readNBytes(4096).toString(Charsets.UTF_8).trim()
        assertTrue(process.waitFor(3, TimeUnit.SECONDS))
        assertEquals("not-found", output)
    }

    private fun clearStaging(root: Path) {
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) return
        Files.walk(root).use { entries ->
            entries.sorted(Comparator.reverseOrder()).filter { it != root }.forEach(Files::deleteIfExists)
        }
    }

    private fun <T> withRepositoryTemporaryDirectory(prefix: String, action: (Path) -> T): T {
        val base = createRepositoryTemporaryDirectory(prefix)
        var actionFailure: Throwable? = null
        try {
            return action(base)
        } catch (failure: Throwable) {
            actionFailure = failure
            throw failure
        } finally {
            try {
                deleteRepositoryTemporaryDirectory(base)
            } catch (cleanup: Throwable) {
                actionFailure?.addSuppressed(cleanup) ?: throw cleanup
            }
        }
    }

    private fun sha256(path: Path): String = MessageDigest.getInstance("SHA-256")
        .digest(Files.readAllBytes(path))
        .joinToString("") { "%02x".format(it) }

    private companion object {
        @JvmStatic
        fun main(args: Array<String>) {
            require(args.size == 2)
            when (args[0]) {
                "private-control-poison-probe" -> LinuxBubblewrapBoundaryTest().runPrivateControlPoisonProbe(Path.of(args[1]))
                "private-control-bind-probe" -> LinuxBubblewrapBoundaryTest().runPrivateControlBindProbe(Path.of(args[1]))
                "statx-policy-probe" -> LinuxBubblewrapBoundaryTest().runStatxPolicyProbe(Path.of(args[1]))
                "host-mount-churn-restart-probe" -> LinuxBubblewrapBoundaryTest().runHostMountChurnRestartProbe(Path.of(args[1]))
                "setup-restart-barrier-probe" -> LinuxBubblewrapBoundaryTest().runSetupRestartBarrierProbe(Path.of(args[1]))
                else -> error("unknown native boundary probe")
            }
        }

        val BWRAP: Path = Path.of("/usr/bin/bwrap")
        val PRLIMIT: Path = Path.of("/usr/bin/prlimit")
        val SYSTEMD_RUN: Path = Path.of("/usr/bin/systemd-run")
        val SYSTEMCTL: Path = Path.of("/usr/bin/systemctl")
        val BASH: Path = Path.of("/usr/bin/bash")
        val CC: Path = Path.of("/usr/bin/cc")
        val SETFACL: Path = Path.of("/usr/bin/setfacl")
        val USER_RUNTIME: Path by lazy {
            Path.of("/run/user/${(Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toInt()}")
        }
        val SECURITY_TOOLS = listOf(BWRAP, PRLIMIT, SYSTEMD_RUN, SYSTEMCTL, BASH)
        val GATE_HELPER_RESULT: Result<Path> by lazy { runCatching(::productionAcpGateHelper) }
        val PROBE_RESULT: Result<Path> by lazy {
            runCatching {
                val source = Path.of(
                    requireNotNull(LinuxBubblewrapBoundaryTest::class.java.getResource("/acp/sandbox_probe.c")).toURI(),
                )
                compileStatic(source, "acp-static-probe-")
            }
        }
        val GATE_HELPER: Path get() = GATE_HELPER_RESULT.getOrThrow()
        val PROBE: Path get() = PROBE_RESULT.getOrThrow()
        val PROBE_DESTINATION: Path = Path.of("/decomp-acp-test-probe")
        val OWNER_ONLY = setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE,
        )
        val OWNER_READ_EXECUTE = setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_EXECUTE,
        )
        val OWNER_READ_WRITE = setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
        )
        val OWNER_EXECUTABLE = setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE,
        )
        val TEST_LIMITS = AcpSandboxResourceLimits(
            maximumProcesses = 12,
            maximumOpenFiles = 64,
            maximumFileBytes = 64L * 1024 * 1024,
            maximumAddressSpaceBytes = 256L * 1024 * 1024,
            maximumCpuSeconds = 8,
        )

        private val staticFixtureDirectories = ConcurrentLinkedQueue<Path>()

        @AfterAll
        @JvmStatic
        fun removeStaticFixtures() {
            val failures = mutableListOf<Throwable>()
            while (true) {
                val directory = staticFixtureDirectories.poll() ?: break
                runCatching { deleteRepositoryTemporaryDirectory(directory) }
                    .exceptionOrNull()?.let(failures::add)
            }
            if (failures.isNotEmpty()) {
                val failure = IOException("static ACP test fixture cleanup was not proven", failures.first())
                failures.drop(1).forEach(failure::addSuppressed)
                throw failure
            }
        }

        private fun repositoryRoot(): Path {
            var repository = Path.of("").toAbsolutePath().normalize()
            while (!Files.exists(repository.resolve(".git"), LinkOption.NOFOLLOW_LINKS) ||
                !Files.isRegularFile(repository.resolve("gradlew"), LinkOption.NOFOLLOW_LINKS)
            ) {
                repository = repository.parent ?: throw IllegalStateException("test is not running inside the repository")
            }
            return repository.toRealPath()
        }

        private fun repositoryTemporaryParent(): Path {
            val repository = repositoryRoot()
            var current = repository
            val created = mutableListOf<Path>()
            try {
                for (component in listOf("build", "tmp", "acp-boundary-tests")) {
                    val child = current.resolve(component).normalize()
                    if (!child.startsWith(repository) || child.parent != current || current.toRealPath() != current) {
                        throw IOException("ACP test temporary parent would escape the repository")
                    }
                    if (!Files.exists(child, LinkOption.NOFOLLOW_LINKS)) {
                        try {
                            Files.createDirectory(child)
                            created.add(child)
                        } catch (_: FileAlreadyExistsException) {
                            // Another test worker created the same repository-local parent.
                        }
                    }
                    val attributes = Files.readAttributes(
                        child,
                        BasicFileAttributes::class.java,
                        LinkOption.NOFOLLOW_LINKS,
                    )
                    if (!attributes.isDirectory || attributes.isSymbolicLink || child.toRealPath() != child) {
                        throw IOException("ACP test temporary parent contains a noncanonical directory")
                    }
                    current = child
                }
                return current
            } catch (failure: Throwable) {
                created.asReversed().forEach { path ->
                    runCatching { Files.deleteIfExists(path) }.exceptionOrNull()?.let(failure::addSuppressed)
                }
                throw failure
            }
        }

        private fun createRepositoryTemporaryDirectory(prefix: String): Path {
            val parent = repositoryTemporaryParent()
            val repository = repositoryRoot()
            var base: Path? = null
            try {
                base = Files.createTempDirectory(parent, prefix).toAbsolutePath().normalize()
                if (!base.startsWith(repository) || base.parent != parent || base.toRealPath() != base) {
                    throw IOException("ACP test temporary directory escaped the repository")
                }
                return base
            } catch (failure: Throwable) {
                base?.let { path ->
                    runCatching { deleteRepositoryTemporaryDirectory(path) }
                        .exceptionOrNull()?.let(failure::addSuppressed)
                }
                throw failure
            }
        }

        private fun deleteRepositoryTemporaryDirectory(directory: Path) {
            val repository = repositoryRoot()
            if (!directory.isAbsolute || directory != directory.normalize() || !directory.startsWith(repository)) {
                throw IOException("refusing to clean an ACP test directory outside the repository")
            }
            if (Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
                Files.walk(directory).use { entries ->
                    entries.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
                }
            } else {
                Files.deleteIfExists(directory)
            }
        }

        private fun compileStatic(source: Path, prefix: String): Path {
            val directory = createRepositoryTemporaryDirectory(prefix)
            try {
                val output = directory.resolve("program")
                val process = ProcessBuilder(
                    CC.toString(), "-std=c11", "-O2", "-static", source.toString(), "-o", output.toString(),
                ).redirectErrorStream(true).start()
                val diagnostics = process.inputStream.readNBytes(32 * 1024).toString(Charsets.UTF_8)
                if (!process.waitFor(20, TimeUnit.SECONDS) || process.exitValue() != 0) {
                    throw IOException("static fixture compile failed: $diagnostics")
                }
                staticFixtureDirectories.add(directory)
                return output
            } catch (failure: Throwable) {
                runCatching { deleteRepositoryTemporaryDirectory(directory) }
                    .exceptionOrNull()?.let(failure::addSuppressed)
                throw failure
            }
        }
    }
}
