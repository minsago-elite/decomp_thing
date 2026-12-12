package decompengine.acp

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.LinkOption
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LinuxFilesystemSyscallsTest {
    @Test
    fun `directory listing charges each entry before retaining later names`() {
        val root = Files.createTempDirectory("directory-entry-accounting-")
        repeat(100) { index -> Files.writeString(root.resolve("entry-$index"), "x") }
        val descriptor = LinuxFilesystemSyscalls.openRoot(root)
        var charged = 0
        try {
            val failure = assertFailsWith<IOException> {
                LinuxFilesystemSyscalls.directoryEntryNames(descriptor, maximumEntries = 1_000,
                    onEntry = {
                        charged++
                        if (charged == 3) throw IOException("aggregate entry allowance exhausted")
                    })
            }
            assertEquals("aggregate entry allowance exhausted", failure.message)
            assertEquals(3, charged, "enumeration must stop at the first rejected entry")
        } finally {
            descriptor.close()
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `changing a pinned lock mode does not release the process record lock`() {
        val parent = Files.createDirectories(Path.of("build/test-tmp/pinned-mode-lock").toAbsolutePath())
        val root = Files.createDirectory(parent.resolve(java.util.UUID.randomUUID().toString()))
        val lockPath = root.resolve("lock")
        Files.writeString(lockPath, "lock")
        Files.setPosixFilePermissions(lockPath,
            java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"))
        val rootDescriptor = LinuxFilesystemSyscalls.openRoot(root)
        val lockDescriptor = LinuxFilesystemSyscalls.openRegularFileAtOrNull(rootDescriptor.fd, "lock")!!
        try {
            FileChannel.open(LinuxFilesystemSyscalls.descriptorPath(lockDescriptor), READ, WRITE).use { channel ->
                channel.lock().use {
                    LinuxFilesystemSyscalls.chmodPinnedViaProcFd(lockDescriptor, 0x180)
                    val script = "import fcntl,sys\nf=open(sys.argv[1], 'r+')\ntry:\n fcntl.lockf(f, fcntl.LOCK_EX|fcntl.LOCK_NB)\n print('ACQUIRED')\nexcept BlockingIOError:\n print('BLOCKED')\n"
                    val contender = ProcessBuilder("python3", "-c", script, lockPath.toString())
                        .redirectErrorStream(true).start()
                    assertTrue(contender.waitFor(5, TimeUnit.SECONDS), "cross-process lock probe timed out")
                    val output = contender.inputStream.readAllBytes().toString(Charsets.UTF_8)
                    assertEquals(0, contender.exitValue(), output)
                    assertEquals("BLOCKED", output.trim(), "chmod must not close another descriptor for the locked inode")
                }
            }
        } finally {
            lockDescriptor.close()
            rootDescriptor.close()
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `prefix observations retain successful owners through a later failed pin and cleanup`() {
        var clock = 0L
        val prefix = requireNotNull(RuntimeCopyStatistics.Prefix.create {
            val elapsed = clock++
            longArrayOf(elapsed, 100L - elapsed)
        })
        val prepare = RuntimeCopyStatistics()
        prefix.retain(RuntimeCopyStatistics.Prefix.Owner.PREPARE, prepare)
        prefix.measure(RuntimeCopyStatistics.Prefix.Phase.PREPARE) {
            prepare.copy.started(); prepare.copy.read(13); prepare.copy.written(13); prepare.copy.completed()
        }
        val validation = requireNotNull(prefix.statistics(RuntimeCopyStatistics.Prefix.Owner.VALIDATE))
        prefix.measure(RuntimeCopyStatistics.Prefix.Phase.VALIDATE) {
            validation.hash.started(); validation.hash.read(7); validation.hash.completed()
        }
        val primary = IllegalStateException("authored action failure")
        val caught = assertFailsWith<IllegalStateException> {
            prefix.measure(RuntimeCopyStatistics.Prefix.Phase.LAUNCH) {
                prefix.measure(RuntimeCopyStatistics.Prefix.Phase.LAUNCH_PINNING) {
                    prefix.failureCurrent(RuntimeCopyStatistics.Prefix.Failure.TIMEOUT)
                    throw primary
                }
            }
        }
        assertTrue(caught === primary)
        prefix.measure(RuntimeCopyStatistics.Prefix.Phase.BOUNDARY_CLOSE) { Unit }
        val mapped = mappedPrefixFailure(prefix, primary)
        assertTrue(mapped.cause === primary)
        assertTrue(mappedPrefixFailure(prefix, primary).suppressed.isEmpty())
        assertTrue(primary.suppressed.isEmpty())
        val summary = mapped.suppressed.single().message.orEmpty()
        assertTrue(summary.contains("firstObservedFailure=LAUNCH_PINNING,kind=TIMEOUT"), summary)
        assertTrue(summary.contains("failureElapsedNs=8,failureRemainingNs=92"), summary)
        assertTrue(summary.contains("PREPARE:COPY[observed=true,supported=true,files=1/1,readBytes=13"), summary)
        assertTrue(summary.contains("VALIDATE:COPY[observed=false"), summary)
        assertTrue(summary.contains("HASH[observed=true,supported=true,files=1/1,readBytes=7"), summary)
        assertTrue(summary.contains("LAUNCH:3") && summary.contains("inclusiveNs=unknown"), summary)
        assertTrue(summary.contains("BOUNDARY_CLOSE:2"), summary)
        assertTrue(summary.contains("inclusive-overlap-do-not-sum"), summary)
    }

    @Test
    fun `unavailable diagnostic clock cannot change action result or primary failure`() {
        val prefix = requireNotNull(RuntimeCopyStatistics.Prefix.create { error("unavailable observation clock") })
        var actions = 0
        assertEquals(37, prefix.measure(RuntimeCopyStatistics.Prefix.Phase.PREPARE) { actions++; 37 })
        assertEquals(1, actions)
        val primary = IOException("authored primary")
        assertTrue(assertFailsWith<IOException> {
            prefix.measure(RuntimeCopyStatistics.Prefix.Phase.LAUNCH) { throw primary }
        } === primary)
        val mapped = mappedPrefixFailure(prefix, primary)
        assertTrue(mapped.suppressed.single().message.orEmpty().contains("supported=false"))
        assertTrue(primary.suppressed.isEmpty())
        assertEquals("authored primary", primary.message)
    }

    @Test
    fun `repeated phase observations remain bounded and never skip the action`() {
        val prefix = requireNotNull(RuntimeCopyStatistics.Prefix.create { longArrayOf(0, 1) })
        var actions = 0
        repeat(1000) { prefix.measure(RuntimeCopyStatistics.Prefix.Phase.PREPARE) { actions++ } }
        assertEquals(1000, actions)
        val primary = IOException("bounded diagnostic")
        val mapped = mappedPrefixFailure(prefix, primary)
        val summary = mapped.suppressed.single().message.orEmpty()
        assertTrue(primary.suppressed.isEmpty())
        assertTrue(RuntimeCopyStatistics.Prefix.Phase.entries.size <= 32)
        assertTrue(summary.length <= 16 * 1024)
        assertTrue(summary.contains("supported=false"))
        assertFalse(summary.contains("bounded diagnostic"))
    }

    @Test
    fun `fresh prefix mapping never inspects foreign causes or appends fallback records`() {
        val cause = OpaquePrefixCause()
        val existing = List(9) { IOException("existing foreign $it") }
        existing.forEach(cause::addSuppressed)
        val facts = decompengine.agent.AgentFailure(
            decompengine.agent.AgentFailureKind.CONFIGURATION, "authored mapped failure",
            retryable = true, details = mapOf("fixed" to "control"),
        )
        val prefix = requireNotNull(RuntimeCopyStatistics.Prefix.create { longArrayOf(0, 1) })
        val first = mappedPrefixFailure(prefix, cause, facts)
        assertTrue(first.failure === facts && first.cause === cause)
        assertEquals(null, first.receipt)
        assertEquals(facts.message, first.message)
        assertEquals(1, first.suppressed.size)
        assertFalse(first.suppressed.single().message.orEmpty().contains("foreign"))
        assertTrue(mappedPrefixFailure(prefix, cause, facts).suppressed.isEmpty())
        assertTrue(mappedPrefixFailure(null, cause, facts).suppressed.isEmpty())
        val wrongOwner = requireNotNull(RuntimeCopyStatistics.Prefix.create { longArrayOf(0, 1) })
        wrongOwner.javaClass.getDeclaredField("ownerThread").apply { isAccessible = true }
            .set(wrongOwner, Thread("unstarted-observation-owner")) // Never start a thread.
        assertTrue(mappedPrefixFailure(wrongOwner, cause, facts).suppressed.isEmpty())
        assertEquals(existing, cause.suppressed.toList())
        assertTrue(RuntimeCopyStatistics.Prefix::class.java.declaredMethods.none { method ->
            method.parameterTypes.any { Throwable::class.java.isAssignableFrom(it) }
        }) // No caller-supplied carrier publication API remains.
    }

    @Test
    fun `optional owner allocation failure does not skip or repeat the original action`() {
        val prefix = requireNotNull(RuntimeCopyStatistics.Prefix.create { longArrayOf(0, 1) })
        var allocations = 0
        val allocate: () -> RuntimeCopyStatistics = { allocations++; throw OutOfMemoryError("authored allocation failure") }
        val statisticsWith = prefix.javaClass.getDeclaredMethod("statisticsWith",
            RuntimeCopyStatistics.Prefix.Owner::class.java, Function0::class.java).apply { isAccessible = true }
        val statistics = statisticsWith.invoke(prefix, RuntimeCopyStatistics.Prefix.Owner.PREPARE, allocate)
        assertEquals(null, statistics)
        assertEquals(1, allocations)
        var actions = 0
        assertEquals(37, prefix.measure(RuntimeCopyStatistics.Prefix.Phase.PREPARE) { actions++; 37 })
        assertEquals(1, actions)
        val original = IOException("authored product failure")
        assertTrue(assertFailsWith<IOException> {
            prefix.measure(RuntimeCopyStatistics.Prefix.Phase.LAUNCH) { actions++; throw original }
        } === original)
        assertEquals(2, actions)
        assertTrue(original.suppressed.isEmpty())
        val summary = mappedPrefixFailure(prefix, original).suppressed.single().message.orEmpty()
        assertTrue(summary.contains("supported=false"), summary)
        assertTrue(summary.contains("PREPARE:unobserved"), summary)
    }

    @Test
    fun `unavailable prefix entry argument preserves leaf action once and original failure`() {
        var entries = 0
        val unavailable = OutOfMemoryError("authored entry argument failure")
        val budgetArgument: () -> ((Long) -> LongArray) = { throw unavailable }
        val create: () -> RuntimeCopyStatistics.Prefix? = {
            entries++
            RuntimeCopyStatistics.Prefix.create(budgetArgument())
        }
        val entry = Class.forName("decompengine.acp.AcpAgentHarnessKt")
            .getDeclaredMethod("createOptionalPrelaunchObservation", Function0::class.java)
            .apply { isAccessible = true }
        assertNull(entry.invoke(null, create)) // Failure occurs before Prefix.create is entered.
        assertEquals(1, entries)

        val leaf = Class.forName("decompengine.acp.LinuxFilesystemSyscallsKt")
            .getDeclaredMethod("measuredCopyOperation", RuntimeCopyStatistics.Bucket::class.java,
                RuntimeCopyStatistics.Operation::class.java, Function0::class.java)
            .apply { isAccessible = true }
        fun invokeLeaf(bucket: RuntimeCopyStatistics.Bucket?, action: () -> Int): Any? = try {
            leaf.invoke(null, bucket, RuntimeCopyStatistics.Operation.CHECK, action)
        } catch (failure: java.lang.reflect.InvocationTargetException) { throw failure.targetException }
        val statistics = RuntimeCopyStatistics()
        val primary = IOException("authored leaf primary")
        var actions = 0
        for (bucket in listOf(null, statistics.copy)) {
            assertEquals(37, invokeLeaf(bucket) { actions++; 37 })
            assertTrue(assertFailsWith<IOException> {
                invokeLeaf(bucket) { actions++; throw primary }
            } === primary)
        }
        assertEquals(4, actions)
        assertTrue(primary.suppressed.isEmpty())
        assertTrue(statistics.copy.summary().contains("CHECK=2/"))
    }

    private class OpaquePrefixCause : IOException("foreign graph must remain opaque") {
        override val cause: Throwable? get() = error("foreign cause graph was read")
    }

    private fun mappedPrefixFailure(
        prefix: RuntimeCopyStatistics.Prefix?,
        cause: Throwable,
        failure: decompengine.agent.AgentFailure = decompengine.agent.AgentFailure(
            decompengine.agent.AgentFailureKind.CONFIGURATION, "authored mapped failure"),
    ): decompengine.agent.AgentExecutionException = Class.forName("decompengine.acp.AcpAgentHarnessKt")
        .getDeclaredMethod("mappedPrelaunchFailure", decompengine.agent.AgentFailure::class.java,
            Throwable::class.java, RuntimeCopyStatistics.Prefix::class.java)
        .apply { isAccessible = true }.invoke(null, failure, cause, prefix) as decompengine.agent.AgentExecutionException

    @Test
    fun `owned statx scratch resets all bytes and retains fresh immutable identities across scopes`() {
        LinuxFilesystemSyscalls.StatxIdentityScratch().use { first ->
            LinuxFilesystemSyscalls.StatxIdentityScratch().use { second ->
                var firstBuffer: com.sun.jna.Memory? = null
                var calls = 0
                var fallbacks = 0
                val fallback = LinuxFileIdentity(LinuxFileKey(3, 99), 0x4000, 4, 5, 6, 7, false, true, false)
                val identities = listOf(11L, 12L).map { inode ->
                    scriptedStatx(first, query = { buffer ->
                        calls++
                        assertEquals(256L, buffer.size())
                        assertContentEquals(ByteArray(256), buffer.getByteArray(0, 256))
                        if (firstBuffer == null) firstBuffer = buffer else assertTrue(firstBuffer === buffer)
                        writeStatxIdentity(buffer, inode)
                        buffer.setByte(255, 0x7f)
                        0L
                    }, fallback = { fallbacks++; fallback })
                }
                assertEquals(listOf(11L, 12L), identities.map { it.key.inode })
                assertEquals(LinuxFileIdentity(LinuxFileKey(2049, 11), 0x81a0, 1001, 1002, 2, 42,
                    true, false, false), identities[0])
                assertTrue(identities[0] !== identities[1])
                assertEquals(11L, identities[0].key.inode) // A later syscall cannot retarget a returned value.
                assertEquals(0, fallbacks)
                val incomplete = scriptedStatx(first, query = { buffer ->
                    calls++
                    assertContentEquals(ByteArray(256), buffer.getByteArray(0, 256))
                    buffer.setInt(0, 0x11f) // Prior valid mount id must not survive the missing mask.
                    0L
                }, fallback = { fallbacks++; fallback })
                assertEquals(fallback, incomplete)
                assertEquals(1, fallbacks)
                assertEquals(3, calls)
                scriptedStatx(second, query = { buffer ->
                    assertTrue(firstBuffer !== buffer)
                    assertContentEquals(ByteArray(256), buffer.getByteArray(0, 256))
                    writeStatxIdentity(buffer, 13)
                    0L
                })
                assertEquals(11L, identities[0].key.inode)
            }
        }
    }

    @Test
    fun `owned statx scratch preserves retries missing backend fallback and genuine errno refusals`() {
        LinuxFilesystemSyscalls.StatxIdentityScratch().use { scratch ->
            var calls = 0
            val identity = scriptedStatx(scratch, query = { buffer ->
                calls++
                if (calls == 1) { com.sun.jna.Native.setLastError(4); -1L }
                else { writeStatxIdentity(buffer, 21); 0L }
            })
            assertEquals(2, calls)
            assertEquals(21L, identity.key.inode)
            val fallback = identity.copy(key = LinuxFileKey(7, 22))
            for (errno in listOf(1, 38, 95)) {
                var fallbacks = 0
                val actual = scriptedStatx(scratch, query = {
                    com.sun.jna.Native.setLastError(errno); -1L
                }, fallback = { fallbacks++; fallback })
                assertEquals(fallback, actual)
                assertEquals(1, fallbacks)
            }
            var missingBackendFallbacks = 0
            assertEquals(fallback, scriptedStatx(scratch, query = { throw UnsatisfiedLinkError("scripted absent statx") },
                fallback = { missingBackendFallbacks++; fallback }))
            assertEquals(1, missingBackendFallbacks)
            for (errno in listOf(5, 9, 13)) {
                var fallbacks = 0
                val failure = assertFailsWith<LinuxSyscallException> {
                    scriptedStatx(scratch, query = { com.sun.jna.Native.setLastError(errno); -1L },
                        fallback = { fallbacks++; fallback })
                }
                assertEquals(errno, failure.errno)
                assertEquals("inspect pinned descriptor identity failed with errno $errno", failure.message)
                assertEquals(0, fallbacks)
            }
            for (mountId in listOf(0L, -1L)) {
                val failure = assertFailsWith<IOException> {
                    scriptedStatx(scratch, query = { writeStatxIdentity(it, 23); it.setLong(0x90, mountId); 0L })
                }
                assertEquals("descriptor statx returned an invalid mount identity", failure.message)
            }
            val primary = IOException("scripted proc fallback failure")
            val observed = assertFailsWith<IOException> {
                scriptedStatx(scratch, query = { 0L }, fallback = { throw primary })
            }
            assertTrue(observed === primary)
        }
    }

    @Test
    fun `owned statx scratch serializes close with query and never closes borrowed descriptor`() {
        val handle = scriptedMountHandle(-301)
        val scratch = LinuxFilesystemSyscalls.StatxIdentityScratch()
        val memory = CountingStatxMemory()
        replaceStatxMemory(scratch, memory)
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val closing = java.util.concurrent.CountDownLatch(1)
        val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val query = executor.submit<LinuxFileIdentity> {
                scriptedStatx(scratch, fd = handle.fd, query = { buffer ->
                    assertTrue(Thread.holdsLock(scratch))
                    entered.countDown()
                    assertTrue(release.await(2, TimeUnit.SECONDS))
                    assertEquals(0, memory.closes)
                    writeStatxIdentity(buffer, 31)
                    0L
                })
            }
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            val close = executor.submit { closing.countDown(); scratch.close() }
            assertTrue(closing.await(2, TimeUnit.SECONDS))
            assertEquals(0, memory.closes) // Query owns the monitor; no timing-based success criterion.
            release.countDown()
            assertEquals(31L, query.get(2, TimeUnit.SECONDS).key.inode)
            close.get(2, TimeUnit.SECONDS)
            assertEquals(1, memory.closes)
            scratch.close()
            assertEquals(1, memory.closes)
            var queries = 0
            assertFailsWith<IllegalStateException> { scriptedStatx(scratch, query = { queries++; 0L }) }
            assertFailsWith<IllegalStateException> { scratch.identity(handle.fd) }
            assertEquals(0, queries)
            assertEquals(-301, handle.whileOpen { it })
        } finally {
            release.countDown()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS))
            scratch.close()
        }
    }

    @Test
    fun `owned statx pathname and statistics reset across interrupted retries without shared scope state`() {
        LinuxFilesystemSyscalls.StatxIdentityScratch().use { first ->
            LinuxFilesystemSyscalls.StatxIdentityScratch().use { second ->
                val field = first.javaClass.getDeclaredField("emptyPath").apply { isAccessible = true }
                val firstPath = field.get(first) as ByteArray
                val secondPath = field.get(second) as ByteArray
                assertTrue(firstPath !== secondPath)
                assertContentEquals(byteArrayOf(0), firstPath)
                assertContentEquals(byteArrayOf(0), secondPath)
                firstPath[0] = 65
                secondPath[0] = 66
                var calls = 0
                val observed = scriptedStatx(first, query = { buffer ->
                    assertTrue(Thread.holdsLock(first))
                    assertTrue(firstPath === field.get(first))
                    assertContentEquals(byteArrayOf(0), firstPath)
                    assertContentEquals(ByteArray(256), buffer.getByteArray(0, 256))
                    assertEquals(66.toByte(), secondPath.single())
                    calls++
                    if (calls == 1) {
                        writeStatxIdentity(buffer, 70)
                        buffer.setByte(255, 0x7f)
                        firstPath[0] = 67
                        com.sun.jna.Native.setLastError(4)
                        -1L
                    } else {
                        writeStatxIdentity(buffer, 71)
                        0L
                    }
                })
                assertEquals(2, calls)
                assertEquals(71L, observed.key.inode)
                firstPath[0] = 68
                val other = scriptedStatx(second, query = { buffer ->
                    assertContentEquals(byteArrayOf(0), secondPath)
                    assertEquals(68.toByte(), firstPath.single())
                    writeStatxIdentity(buffer, 72)
                    0L
                })
                assertEquals(72L, other.key.inode)
                assertEquals(71L, observed.key.inode)
                first.close()
                var closedCalls = 0
                assertFailsWith<IllegalStateException> {
                    scriptedStatx(first, query = { closedCalls++; 0L })
                }
                assertEquals(0, closedCalls)
                assertEquals(68.toByte(), firstPath.single()) // Closed admission refuses before touching storage.
            }
        }
    }

    @Test
    fun `owned statx byte pathname observes actual unlinked and replacement descriptors without retaining identity`() {
        val path = createTempDirectory(Files.createDirectories(Path.of("build")).toAbsolutePath(),
            "statx-byte-path-").normalize()
        try {
            LinuxFilesystemSyscalls.requireSupported(path)
            Files.writeString(path.resolve("record"), "first")
            LinuxFilesystemSyscalls.openRoot(path).use { directory ->
                LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "record")!!.use { original ->
                    val scratch = LinuxFilesystemSyscalls.StatxIdentityScratch()
                    try {
                        assertEquals(LinuxFilesystemSyscalls.identity(directory.fd), scratch.identity(directory.fd))
                        assertEquals(original.identity, scratch.identity(original.fd))
                        Files.delete(path.resolve("record"))
                        Files.writeString(path.resolve("record"), "replacement")
                        val unlinked = LinuxFilesystemSyscalls.identity(original.fd)
                        assertEquals(0, unlinked.linkCount)
                        assertEquals(unlinked, scratch.identity(original.fd))
                        LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "record")!!.use { replacement ->
                            assertTrue(original.identity.key != replacement.identity.key)
                            assertEquals(replacement.identity, scratch.identity(replacement.fd))
                            assertEquals(unlinked, scratch.identity(original.fd))
                        }
                        val expectedFailure = assertFailsWith<IOException> { LinuxFilesystemSyscalls.identity(-1) }
                        val actualFailure = assertFailsWith<IOException> { scratch.identity(-1) }
                        assertEquals(expectedFailure::class, actualFailure::class)
                        if (expectedFailure is LinuxSyscallException) {
                            assertEquals(expectedFailure.errno, (actualFailure as LinuxSyscallException).errno)
                        } else {
                            assertEquals(expectedFailure.message, actualFailure.message)
                        }
                    } finally {
                        scratch.close()
                    }
                    // Scratch owns no borrowed descriptor; both native query paths still observe it after close.
                    assertEquals(0, LinuxFilesystemSyscalls.identity(original.fd).linkCount)
                    assertFailsWith<IllegalStateException> { scratch.identity(original.fd) }
                }
            }
        } finally {
            path.toFile().deleteRecursively()
        }
    }

    @Test
    fun `owned direct statx binds the real ABI and preserves immediate errno and successful observations`() {
        val path = createTempDirectory(Files.createDirectories(Path.of("build")).toAbsolutePath(),
            "statx-direct-").normalize()
        try {
            LinuxFilesystemSyscalls.requireSupported(path)
            LinuxFilesystemSyscalls.openRoot(path).use { directory ->
                LinuxFilesystemSyscalls.StatxIdentityScratch().use { scratch ->
                    assertEquals(LinuxFilesystemSyscalls.identity(directory.fd), scratch.identity(directory.fd))
                    assertTrue(com.sun.jna.Native.registered(LinuxOwnedStatxDirect::class.java),
                        "required native lane must exercise the direct binding, not silently qualify its proxy fallback")
                    com.sun.jna.Memory(256).use { statistics ->
                        val emptyPath = byteArrayOf(0)
                        statistics.clear()
                        com.sun.jna.Native.setLastError(123)
                        val failed = LinuxOwnedStatxDirect.statx(-1, emptyPath, 0x1100, 0x17ff, statistics)
                        val error = com.sun.jna.Native.getLastError()
                        assertEquals(-1, failed)
                        assertEquals(9, error)
                        statistics.clear()
                        com.sun.jna.Native.setLastError(117)
                        val succeeded = LinuxOwnedStatxDirect.statx(directory.fd, emptyPath, 0x1100, 0x17ff, statistics)
                        assertEquals(0, succeeded) // A stale errno must not become a LastErrorException on success.
                        assertEquals(0x111f, statistics.getInt(0) and 0x111f)
                        assertEquals(directory.identity.mountId, statistics.getLong(0x90))
                    }
                    assertEquals(directory.identity, scratch.identity(directory.fd))
                }
                assertEquals(directory.identity, LinuxFilesystemSyscalls.identity(directory.fd))
            }
        } finally {
            path.toFile().deleteRecursively()
        }
    }

    @Test
    fun `path metadata probe matches no-follow unix metadata and distinguishes missing entries`() {
        val root = createTempDirectory(Files.createDirectories(Path.of("build")).toAbsolutePath(),
            "statx-path-metadata-").normalize()
        try {
            LinuxFilesystemSyscalls.requireSupported(root)
            val file = root.resolve("record")
            Files.writeString(file, "bounded metadata probe")
            val link = root.resolve("record-link")
            Files.createSymbolicLink(link, file.fileName)
            LinuxFilesystemSyscalls.pathMetadataProbe().use { probe ->
                fun assertMatches(path: Path) {
                    val actual = requireNotNull(probe.stat(path))
                    val attrs = Files.readAttributes(path,
                        "unix:dev,ino,mode,nlink,size,lastModifiedTime,ctime", java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    assertTrue(actual.complete)
                    assertEquals((attrs["dev"] as Number).toLong(), actual.device)
                    assertEquals((attrs["ino"] as Number).toLong(), actual.inode)
                    assertEquals((attrs["mode"] as Number).toInt(), actual.mode)
                    assertEquals((attrs["nlink"] as Number).toInt(), actual.linkCount)
                    assertEquals((attrs["size"] as Number).toLong(), actual.size)
                    val modified = (attrs["lastModifiedTime"] as java.nio.file.attribute.FileTime).toInstant()
                    val changed = (attrs["ctime"] as java.nio.file.attribute.FileTime).toInstant()
                    assertEquals(modified.epochSecond, actual.modifiedSeconds)
                    assertEquals(modified.nano, actual.modifiedNanoseconds)
                    assertEquals(changed.epochSecond, actual.changedSeconds)
                    assertEquals(changed.nano, actual.changedNanoseconds)
                }
                assertMatches(file)
                assertMatches(link) // AT_SYMLINK_NOFOLLOW preserves the entry, not target, identity.
                assertTrue(probe.stat(link)!!.mode and 0xf000 == 0xa000)
                assertNull(probe.stat(root.resolve("missing")))
            }
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun `owned statx bulk decoding matches native field decoding with one reusable snapshot per scope`() {
        LinuxFilesystemSyscalls.StatxIdentityScratch().use { scratch ->
            val memory = BulkStatxMemory(scratch)
            replaceStatxMemory(scratch, memory)
            val retained = mutableListOf<LinuxFileIdentity>()
            val modes = listOf(0x81a0, 0x41ed, 0xa1ff, 0, 0x61a0)
            val majors = listOf(0, 8, -1, 0x12345678, Int.MIN_VALUE)
            val minors = listOf(0, 1, -1, Int.MIN_VALUE, Int.MAX_VALUE)
            modes.forEachIndexed { index, mode ->
                var expected: LinuxFileIdentity? = null
                val priorPrimitiveReads = memory.primitiveReads
                val observed = scriptedStatx(scratch, query = { buffer ->
                    writeStatxIdentity(buffer, if (index == 4) -1L else 100L + index)
                    buffer.setInt(0x10, listOf(0, 1, -1, Int.MIN_VALUE, Int.MAX_VALUE)[index])
                    buffer.setInt(0x14, Int.MIN_VALUE + index)
                    buffer.setInt(0x18, Int.MAX_VALUE - index)
                    buffer.setShort(0x1c, mode.toShort())
                    buffer.setInt(0x88, majors[index]); buffer.setInt(0x8c, minors[index])
                    buffer.setLong(0x90, if (index == 4) Long.MAX_VALUE else 1L + index)
                    expected = genericStatxDecode(buffer)
                    0L
                })
                assertEquals(expected, observed)
                assertEquals(9, memory.primitiveReads - priorPrimitiveReads,
                    "only the unmodified generic reference performs individual native field reads")
                assertEquals(index + 1, memory.bulkReads)
                retained.add(observed)
            }
            assertEquals(100L, retained.first().key.inode)
            assertTrue(retained.zipWithNext().all { (first, second) -> first !== second })
            LinuxFilesystemSyscalls.StatxIdentityScratch().use { other ->
                val otherMemory = BulkStatxMemory(other)
                replaceStatxMemory(other, otherMemory)
                scriptedStatx(other, query = { buffer -> writeStatxIdentity(buffer, 55); 0L })
                assertTrue(requireNotNull(memory.destination) !== requireNotNull(otherMemory.destination))
            }
            assertEquals(100L, retained.first().key.inode)
            scratch.close(); scratch.close()
            assertEquals(1, memory.closes)
        }
    }

    @Test
    fun `owned statx bulk copy follows successful queries and preserves retry fallback failure and closed refusal`() {
        LinuxFilesystemSyscalls.StatxIdentityScratch().use { scratch ->
            val memory = BulkStatxMemory(scratch)
            replaceStatxMemory(scratch, memory)
            val first = scriptedStatx(scratch, query = { buffer -> writeStatxIdentity(buffer, 61); 0L })
            requireNotNull(memory.destination).fill(0x55)
            var attempts = 0
            val retried = scriptedStatx(scratch, query = { buffer ->
                assertEquals(1, memory.bulkReads, "interrupted attempts cannot publish a copied result")
                attempts++
                writeStatxIdentity(buffer, 61L + attempts)
                if (attempts == 1) { com.sun.jna.Native.setLastError(4); -1L } else 0L
            })
            assertEquals(2, attempts)
            assertEquals(63L, retried.key.inode)
            assertEquals(61L, first.key.inode)
            assertEquals(2, memory.bulkReads)
            val fallback = first.copy(key = LinuxFileKey(7, 99))
            var fallbacks = 0
            for (errno in listOf(1, 38, 95)) {
                assertEquals(fallback, scriptedStatx(scratch, query = { buffer ->
                    writeStatxIdentity(buffer, 64); com.sun.jna.Native.setLastError(errno); -1L
                }, fallback = { fallbacks++; fallback }))
                assertEquals(2, memory.bulkReads)
            }
            assertEquals(fallback, scriptedStatx(scratch,
                query = { throw UnsatisfiedLinkError("authored unavailable backend") },
                fallback = { fallbacks++; fallback }))
            assertEquals(2, memory.bulkReads)
            for (errno in listOf(5, 9, 13)) {
                val failed = assertFailsWith<LinuxSyscallException> {
                    scriptedStatx(scratch, query = { com.sun.jna.Native.setLastError(errno); -1L },
                        fallback = { error("genuine errno cannot fall back") })
                }
                assertEquals(errno, failed.errno)
                assertEquals(2, memory.bulkReads)
            }
            assertEquals(fallback, scriptedStatx(scratch, query = { buffer -> buffer.setInt(0, 0x11f); 0L },
                fallback = { fallbacks++; fallback }))
            assertEquals(5, fallbacks)
            assertEquals(3, memory.bulkReads)
            val copyFailure = IOException("authored bulk copy failure after data delivery")
            memory.copyFailure = copyFailure
            assertTrue(assertFailsWith<IOException> {
                scriptedStatx(scratch, query = { buffer -> writeStatxIdentity(buffer, 65); 0L },
                    fallback = { error("copy failure cannot become backend fallback") })
            } === copyFailure)
            assertEquals(4, memory.bulkReads)
            memory.copyFailure = null
            val next = scriptedStatx(scratch, query = { buffer -> writeStatxIdentity(buffer, 66); 0L })
            assertEquals(66L, next.key.inode)
            assertEquals(61L, first.key.inode)
            assertEquals(5, memory.bulkReads)
            assertEquals(0, memory.primitiveReads)
            scratch.close(); scratch.close()
            var closedQueries = 0
            assertFailsWith<IllegalStateException> { scriptedStatx(scratch, query = { closedQueries++; 0L }) }
            assertEquals(0, closedQueries)
            assertEquals(5, memory.bulkReads)
            assertEquals(1, memory.closes)
        }
    }

    private fun genericStatxDecode(memory: com.sun.jna.Memory): LinuxFileIdentity? = try {
        LinuxFilesystemSyscalls::class.java.getDeclaredMethod("decodeDescriptorStatxIdentity", com.sun.jna.Memory::class.java)
            .apply { isAccessible = true }.invoke(LinuxFilesystemSyscalls, memory) as LinuxFileIdentity?
    } catch (failure: java.lang.reflect.InvocationTargetException) { throw failure.targetException }

    private class BulkStatxMemory(private val owner: Any) : com.sun.jna.Memory(256) {
        var bulkReads = 0
        var primitiveReads = 0
        var closes = 0
        var destination: ByteArray? = null
        var copyFailure: IOException? = null
        override fun read(offset: Long, buffer: ByteArray, index: Int, length: Int) {
            assertTrue(Thread.holdsLock(owner))
            assertEquals(0L, offset); assertEquals(0, index); assertEquals(256, length)
            destination?.let { assertTrue(it === buffer) } ?: run { destination = buffer }
            bulkReads++
            super.read(offset, buffer, index, length)
            copyFailure?.let { throw it }
        }
        override fun getInt(offset: Long): Int { primitiveReads++; return super.getInt(offset) }
        override fun getLong(offset: Long): Long { primitiveReads++; return super.getLong(offset) }
        override fun getShort(offset: Long): Short { primitiveReads++; return super.getShort(offset) }
        override fun close() { closes++; super.close() }
    }

    private fun writeStatxIdentity(buffer: com.sun.jna.Memory, inode: Long) {
        buffer.setInt(0, 0x111f)
        buffer.setInt(0x10, 2)
        buffer.setInt(0x14, 1001)
        buffer.setInt(0x18, 1002)
        buffer.setShort(0x1c, 0x81a0.toShort())
        buffer.setLong(0x20, inode)
        buffer.setInt(0x88, 8)
        buffer.setInt(0x8c, 1)
        buffer.setLong(0x90, 42)
    }

    private fun scriptedStatx(
        scratch: LinuxFilesystemSyscalls.StatxIdentityScratch,
        fd: Int = -300,
        query: (com.sun.jna.Memory) -> Long,
        fallback: () -> LinuxFileIdentity = { error("unexpected scripted proc fallback") },
    ): LinuxFileIdentity = try {
        val method = scratch.javaClass.getDeclaredMethod("identityWith", Int::class.javaPrimitiveType,
            Function1::class.java, Function0::class.java).apply { isAccessible = true }
        method.invoke(scratch, fd, query, fallback) as LinuxFileIdentity
    } catch (failure: java.lang.reflect.InvocationTargetException) { throw failure.targetException }

    private class CountingStatxMemory : com.sun.jna.Memory(256) {
        @Volatile var closes = 0
        override fun close() { closes++; super.close() }
    }

    private fun replaceStatxMemory(scratch: LinuxFilesystemSyscalls.StatxIdentityScratch, memory: com.sun.jna.Memory) {
        val field = scratch.javaClass.getDeclaredField("statistics").apply { isAccessible = true }
        (field.get(scratch) as com.sun.jna.Memory).close()
        field.set(scratch, memory)
    }

    @Test
    fun `owned mount poll scratch resets stale bytes isolates scopes and never caches observations`() {
        val firstHandle = scriptedMountHandle(-101)
        val secondHandle = scriptedMountHandle(-102)
        LinuxFilesystemSyscalls.MountMetadataPollScratch(firstHandle).use { first ->
            LinuxFilesystemSyscalls.MountMetadataPollScratch(secondHandle).use { second ->
                var firstBuffer: com.sun.jna.Memory? = null
                var secondBuffer: com.sun.jna.Memory? = null
                var calls = 0
                val changed = listOf(0, 2, 0).map { event ->
                    val observation = scriptedMountPoll(first) { buffer ->
                        calls++
                        assertEquals(8L, buffer.size())
                        assertEquals(-101, buffer.getInt(0))
                        assertEquals(10, buffer.getShort(4).toInt()) // POLLPRI | POLLERR
                        assertEquals(0, buffer.getShort(6).toInt())
                        if (firstBuffer == null) firstBuffer = buffer else assertTrue(firstBuffer === buffer)
                        buffer.setShort(6, event.toShort())
                        1
                    }
                    LinuxFilesystemSyscalls.mountMetadataPollChanged(observation)
                }
                assertEquals(listOf(false, true, false), changed) // Scope latch is separate; scratch never caches.
                assertEquals(3, calls)
                scriptedMountPoll(second) { buffer ->
                    secondBuffer = buffer
                    assertEquals(-102, buffer.getInt(0))
                    assertEquals(0, buffer.getShort(6).toInt())
                    0
                }
                assertTrue(firstBuffer !== secondBuffer)
                val raw = scriptedMountPoll(first) { buffer -> buffer.setShort(6, 0x8002.toShort()); 1 }
                assertEquals((1L shl 32) or 0x8002L, raw)
                assertTrue(LinuxFilesystemSyscalls.mountMetadataPollChanged(raw))
                val zero = scriptedMountPoll(first) { buffer -> buffer.setShort(6, 8); 0 }
                assertFalse(LinuxFilesystemSyscalls.mountMetadataPollChanged(zero))
            }
        }
        assertEquals(-101, firstHandle.whileOpen { it }) // Scratch must not close the borrowed descriptors.
        assertEquals(-102, secondHandle.whileOpen { it })
    }

    @Test
    fun `owned mount poll keeps EINTR errno invalid and hangup semantics`() {
        LinuxFilesystemSyscalls.MountMetadataPollScratch(scriptedMountHandle(-103)).use { scratch ->
            var attempts = 0
            val observation = scriptedMountPoll(scratch) { buffer ->
                attempts++
                if (attempts == 1) { com.sun.jna.Native.setLastError(4); -1 }
                else { buffer.setShort(6, 2); 1 }
            }
            assertEquals(2, attempts)
            assertTrue(LinuxFilesystemSyscalls.mountMetadataPollChanged(observation))
            attempts = 0
            val failure = assertFailsWith<LinuxSyscallException> {
                scriptedMountPoll(scratch) { _ -> attempts++; com.sun.jna.Native.setLastError(5); -1 }
            }
            assertEquals(1, attempts)
            assertEquals(5, failure.errno)
            assertEquals("inspect host mount metadata events failed with errno 5", failure.message)
            for (events in listOf(16, 32)) { // POLLHUP and POLLNVAL remain refused.
                attempts = 0
                val invalid = assertFailsWith<IOException> {
                    scriptedMountPoll(scratch) { buffer -> attempts++; buffer.setShort(6, events.toShort()); 1 }
                }
                assertEquals(1, attempts)
                assertEquals("mountinfo event descriptor is invalid", invalid.message)
            }
            assertEquals(0L, scriptedMountPoll(scratch) { buffer ->
                assertEquals(0, buffer.getShort(6).toInt())
                0
            })
        }
    }

    @Test
    fun `owned mount poll close and closed borrowed handle refuse before query`() {
        val handle = scriptedMountHandle(-104)
        val scratch = LinuxFilesystemSyscalls.MountMetadataPollScratch(handle)
        var queries = 0
        scratch.close(); scratch.close()
        assertFailsWith<IllegalStateException> { scriptedMountPoll(scratch) { queries++; 0 } }
        assertFailsWith<IllegalStateException> { scratch.poll() } // Must refuse before hardwired native poll.
        assertEquals(0, queries)
        assertEquals(-104, handle.whileOpen { it })
        LinuxFilesystemSyscalls.MountMetadataPollScratch(handle).use { active ->
            LinuxDescriptor::class.java.getDeclaredField("ownsDescriptor").apply { isAccessible = true }.setBoolean(handle, false)
            assertFailsWith<IllegalStateException> { scriptedMountPoll(active) { queries++; 0 } }
            assertEquals(0, queries)
        }
    }

    @Test
    fun `owned mount poll close waits for in flight query before freeing its buffer`() {
        val handle = scriptedMountHandle(-105)
        val scratch = LinuxFilesystemSyscalls.MountMetadataPollScratch(handle)
        val memory = CountingMountPollMemory()
        replaceMountPollMemory(scratch, memory)
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val closeStarted = java.util.concurrent.CountDownLatch(1)
        val closeDone = java.util.concurrent.CountDownLatch(1)
        val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val poll = executor.submit<Long> { scriptedMountPoll(scratch) { buffer ->
                entered.countDown()
                assertTrue(release.await(2, TimeUnit.SECONDS))
                assertEquals(0, memory.closes)
                buffer.setShort(6, 2)
                1
            } }
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            val closing = executor.submit { closeStarted.countDown(); scratch.close(); closeDone.countDown() }
            assertTrue(closeStarted.await(2, TimeUnit.SECONDS))
            assertFalse(closeDone.await(50, TimeUnit.MILLISECONDS))
            assertEquals(0, memory.closes)
            release.countDown()
            assertTrue(LinuxFilesystemSyscalls.mountMetadataPollChanged(poll.get(2, TimeUnit.SECONDS)))
            closing.get(2, TimeUnit.SECONDS)
            assertEquals(1, memory.closes)
            scratch.close()
            assertEquals(1, memory.closes)
            assertEquals(-105, handle.whileOpen { it })
        } finally {
            release.countDown()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(2, TimeUnit.SECONDS))
            scratch.close()
        }
    }

    @Test
    fun `owned mount poll bulk reset reuses complete bytes and preserves raw observations`() {
        val handle = scriptedMountHandle(-106)
        val memory = BulkMountPollMemory()
        LinuxFilesystemSyscalls.MountMetadataPollScratch(handle).use { scratch ->
            replaceMountPollMemory(scratch, memory)
            var calls = 0
            for ((result, events) in listOf(1 to 0x8002, 0 to 8, 1 to 0)) {
                val observation = scriptedMountPoll(scratch) { buffer ->
                    calls++
                    assertEquals(calls, memory.writes)
                    assertEquals(-106, buffer.getInt(0))
                    assertEquals(10, buffer.getShort(4).toInt())
                    assertEquals(0, buffer.getShort(6).toInt())
                    buffer.setShort(6, events.toShort())
                    result
                }
                assertEquals((result.toLong() shl 32) or events.toLong(), observation)
                assertEquals(result > 0 && events and 10 != 0,
                    LinuxFilesystemSyscalls.mountMetadataPollChanged(observation))
            }
            assertEquals(3, calls)
        }
        assertEquals(1, memory.closes)
        assertEquals(-106, handle.whileOpen { it })
    }

    @Test
    fun `owned mount poll bulk reset stays outside EINTR retries and refreshes the next query`() {
        val memory = BulkMountPollMemory()
        LinuxFilesystemSyscalls.MountMetadataPollScratch(scriptedMountHandle(-107)).use { scratch ->
            replaceMountPollMemory(scratch, memory)
            var attempts = 0
            val observation = scriptedMountPoll(scratch) { buffer ->
                attempts++
                assertEquals(1, memory.writes)
                if (attempts == 1) {
                    assertEquals(0, buffer.getShort(6).toInt())
                    buffer.setShort(6, 0x8002.toShort())
                    com.sun.jna.Native.setLastError(4)
                    -1
                } else {
                    assertEquals(0x8002, buffer.getShort(6).toInt() and 0xffff)
                    1
                }
            }
            assertEquals(2, attempts)
            assertEquals((1L shl 32) or 0x8002L, observation)
            assertEquals(0L, scriptedMountPoll(scratch) { buffer ->
                assertEquals(2, memory.writes)
                assertEquals(0, buffer.getShort(6).toInt())
                0
            })
        }
    }

    @Test
    fun `owned mount poll bulk copy failure preserves primary without a fabricated syscall observation`() {
        val handle = scriptedMountHandle(-108)
        val memory = BulkMountPollMemory()
        val primary = IOException("authored pollfd copy failure")
        val scratch = LinuxFilesystemSyscalls.MountMetadataPollScratch(handle)
        replaceMountPollMemory(scratch, memory)
        var queries = 0
        try {
            memory.copyFailure = primary
            val caught = assertFailsWith<IOException> {
                scriptedMountPoll(scratch) { queries++; 0 }
            }
            assertTrue(caught === primary)
            assertTrue(caught.suppressed.isEmpty())
            assertNull(scratch.claimFailureObservation(caught))
            assertEquals(0, queries)
            memory.copyFailure = null
            assertEquals(0L, scriptedMountPoll(scratch) { queries++; 0 })
            assertEquals(1, queries)
        } finally {
            scratch.close(); scratch.close()
        }
        assertEquals(1, memory.closes)
        assertEquals(-108, handle.whileOpen { it })
    }

    @Test
    fun `owned mount poll direct ABI preserves raw return immediate errno and stale errno success`() {
        withLinuxDirectory("mount-poll-direct-") { _, directory ->
            LinuxFilesystemSyscalls.MountMetadataPollScratch(directory).use { scratch ->
                val owned = scratch.poll()
                assertTrue(com.sun.jna.Native.registered(LinuxOwnedMountPollDirect::class.java),
                    "required native lane must exercise the direct binding, not silently qualify its proxy fallback")
                assertEquals(LinuxFilesystemSyscalls.mountMetadataChanged(directory),
                    LinuxFilesystemSyscalls.mountMetadataPollChanged(owned))
                val count = com.sun.jna.NativeLong(1)
                com.sun.jna.Native.setLastError(123)
                val failed = LinuxOwnedMountPollDirect.poll(com.sun.jna.Pointer.NULL, count, 0)
                val error = com.sun.jna.Native.getLastError()
                assertEquals(-1, failed)
                assertEquals(14, error) // EFAULT: nfds=1 with a null pollfd pointer.
                com.sun.jna.Memory(8).use { buffer ->
                    buffer.setInt(0, -1) // Linux ignores negative descriptors, clearing their revents.
                    buffer.setShort(4, 10)
                    buffer.setShort(6, 0x7fff)
                    com.sun.jna.Native.setLastError(117)
                    assertEquals(0, LinuxOwnedMountPollDirect.poll(buffer, count, 0))
                    assertEquals(0, buffer.getShort(6).toInt())
                }
                assertEquals(owned, scratch.poll())
            }
            assertEquals(directory.identity, LinuxFilesystemSyscalls.identity(directory.fd))
        }
    }

    private class BulkMountPollMemory : com.sun.jna.Memory(8) {
        var writes = 0
        var closes = 0
        var copyFailure: IOException? = null
        private var input: ByteArray? = null

        override fun write(offset: Long, bytes: ByteArray, index: Int, length: Int) {
            assertEquals(0L, offset)
            assertEquals(0, index)
            assertEquals(8, length)
            assertEquals(8, bytes.size)
            if (input == null) input = bytes else assertTrue(input === bytes)
            writes++
            copyFailure?.let { throw it }
            super.write(offset, bytes, index, length)
        }

        override fun close() { closes++; super.close() }
    }

    private fun scriptedMountHandle(fd: Int) = LinuxDescriptor(fd,
        LinuxFileIdentity(LinuxFileKey(0, 0), 0, 0, 0, 1, 1, false, false, false))

    private fun scriptedMountPoll(
        scratch: LinuxFilesystemSyscalls.MountMetadataPollScratch,
        query: (com.sun.jna.Memory) -> Int,
    ): Long = try {
        val method = scratch.javaClass.getDeclaredMethod("pollWith", Function1::class.java).apply { isAccessible = true }
        method.invoke(scratch, query) as Long
    } catch (failure: java.lang.reflect.InvocationTargetException) { throw failure.targetException }

    private class CountingMountPollMemory : com.sun.jna.Memory(8) {
        @Volatile var closes = 0
        override fun close() { closes++; super.close() }
    }

    private fun replaceMountPollMemory(scratch: LinuxFilesystemSyscalls.MountMetadataPollScratch, memory: com.sun.jna.Memory) {
        val field = scratch.javaClass.getDeclaredField("polled").apply { isAccessible = true }
        (field.get(scratch) as com.sun.jna.Memory).close()
        field.set(scratch, memory)
    }

    @Test
    fun `filesystem capacity is read through the pinned directory descriptor`() {
        withLinuxDirectory("linux-syscall-capacity-") { path, directory ->
            requireInodeCounters(path)
            val capacity = LinuxFilesystemSyscalls.filesystemCapacity(directory)
            val store = Files.getFileStore(path)

            assertEquals(store.totalSpace, capacity.totalBytes)
            assertTrue(capacity.fragmentBytes > 0L)
            assertTrue(capacity.availableBytes in 0L..capacity.totalBytes)
            assertTrue(capacity.totalInodes > 0L)
            assertTrue(capacity.availableInodes in 0L..capacity.totalInodes)
            assertTrue(capacity.maximumNameBytes >= 255L)
            assertFalse(capacity.readOnly)
        }
    }

    @Test
    fun `regular files can be opened reopened and synchronized through descriptors`() {
        withLinuxDirectory("linux-syscall-regular-") { _, directory ->
            val content = "descriptor-owned-state".toByteArray()
            LinuxFilesystemSyscalls.createRegularFile(directory.fd, "state", OWNER_READ_WRITE).use { created ->
                LinuxFilesystemSyscalls.write(created, content) {}
                LinuxFilesystemSyscalls.synchronize(created)
            }
            LinuxFilesystemSyscalls.synchronize(directory)

            LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "state")!!.use { authorized ->
                LinuxFilesystemSyscalls.openReadableFrom(authorized).use { readable ->
                    assertContentEquals(content, LinuxFilesystemSyscalls.read(readable, content.size + 1) {})
                }
                LinuxFilesystemSyscalls.reopenWritable(authorized).use { writable ->
                    LinuxFilesystemSyscalls.synchronize(writable)
                }
                LinuxFilesystemSyscalls.reopenReadWrite(authorized).use { readWrite ->
                    assertContentEquals(content, LinuxFilesystemSyscalls.read(readWrite, content.size + 1) {})
                    LinuxFilesystemSyscalls.synchronize(readWrite)
                }
            }

            assertNull(LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "missing"))
        }
    }

    @Test
    fun `authorized directory reopen follows its pinned object after its name is replaced`() {
        withLinuxDirectory("linux-syscall-directory-reopen-") { path, directory ->
            Files.createDirectory(path.resolve("child"))
            LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, "child").use { authorized ->
                Files.move(path.resolve("child"), path.resolve("moved"))
                Files.createDirectory(path.resolve("child"))
                LinuxFilesystemSyscalls.openDirectoryFrom(authorized).use { reopened ->
                    assertEquals(authorized.identity.key, reopened.identity.key)
                    assertEquals(authorized.identity.mountId, reopened.identity.mountId)
                    LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, "child").use { replacement ->
                        assertFalse(replacement.identity.key == reopened.identity.key &&
                            replacement.identity.mountId == reopened.identity.mountId)
                    }
                }
            }
        }
    }

    @Test
    fun `authorized directory reopen rejects regular files and symlinks`() {
        withLinuxDirectory("linux-syscall-directory-kind-") { path, directory ->
            Files.writeString(path.resolve("file"), "regular")
            Files.createSymbolicLink(path.resolve("link"), Path.of("file"))
            for (name in listOf("file", "link")) {
                LinuxFilesystemSyscalls.openPathAtOrNull(directory.fd, name)!!.use { authorized ->
                    assertFailsWith<IOException> { LinuxFilesystemSyscalls.openDirectoryFrom(authorized).close() }
                }
            }
        }
    }

    @Test
    fun `descriptor relative rename replace works across pinned directories`() {
        withLinuxDirectory("linux-syscall-rename-replace-") { path, directory ->
            Files.createDirectory(path.resolve("from"))
            Files.createDirectory(path.resolve("to"))
            Files.writeString(path.resolve("from/source"), "new payload")
            Files.writeString(path.resolve("to/destination"), "old")
            LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, "from").use { from ->
                LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, "to").use { to ->
                    LinuxFilesystemSyscalls.renameReplace(from.fd, "source", to.fd, "destination")
                }
            }
            assertFalse(Files.exists(path.resolve("from/source")))
            assertEquals("new payload", Files.readString(path.resolve("to/destination")))
        }
    }

    @Test
    fun `descriptor relative exchange works across pinned directories`() {
        withLinuxDirectory("linux-syscall-exchange-cross-directory-") { path, directory ->
            Files.createDirectory(path.resolve("from"))
            Files.createDirectory(path.resolve("to"))
            Files.writeString(path.resolve("from/source"), "left")
            Files.writeString(path.resolve("to/destination"), "right")
            LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, "from").use { from ->
                LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, "to").use { to ->
                    LinuxFilesystemSyscalls.exchange(from.fd, "source", to.fd, "destination")
                }
            }
            assertEquals("right", Files.readString(path.resolve("from/source")))
            assertEquals("left", Files.readString(path.resolve("to/destination")))
        }
    }

    @Test
    fun `cross directory exchange refuses non-directory descriptors and invalid child paths`() {
        withLinuxDirectory("linux-syscall-exchange-refusal-") { path, directory ->
            Files.writeString(path.resolve("file"), "file")
            Files.createDirectory(path.resolve("child"))
            LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "file")!!.use { file ->
                assertFailsWith<IOException> {
                    LinuxFilesystemSyscalls.exchange(file.fd, "entry", directory.fd, "entry")
                }
            }
            assertFailsWith<IllegalArgumentException> {
                LinuxFilesystemSyscalls.exchange(directory.fd, "../file", directory.fd, "entry")
            }
            assertFailsWith<IllegalArgumentException> {
                LinuxFilesystemSyscalls.exchange(directory.fd, ".", directory.fd, "entry")
            }
            assertFailsWith<IOException> {
                LinuxFilesystemSyscalls.exchange(directory.fd, "missing", directory.fd, "also-missing")
            }
            assertTrue(Files.isDirectory(path.resolve("child")))
        }
    }

    @Test
    fun `descriptor directory metadata reports statx fields without changing atime`() {
        withLinuxDirectory("linux-syscall-directory-metadata-") { path, directory ->
            Files.createDirectory(path.resolve("metadata"))
            val target = path.resolve("metadata")
            Files.writeString(target.resolve("child"), "payload")
            val committedAtime = java.time.Instant.ofEpochSecond(1_234_567_890L, 123_456_789)
            Files.setAttribute(target, "basic:lastAccessTime",
                java.nio.file.attribute.FileTime.from(committedAtime), LinkOption.NOFOLLOW_LINKS)
            LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, "metadata").use { descriptor ->
                val before = LinuxFilesystemSyscalls.fileState(descriptor)
                val metadata = LinuxFilesystemSyscalls.directoryMetadata(descriptor)
                val unix = Files.readAttributes(target, "unix:mode,uid,gid,nlink,size")
                assertEquals(descriptor.identity.key, metadata.identity.key)
                assertTrue(metadata.identity.isDirectory)
                assertEquals((unix["mode"] as Number).toInt(), metadata.mode)
                assertEquals((unix["uid"] as Number).toInt(), metadata.uid)
                assertEquals((unix["gid"] as Number).toInt(), metadata.gid)
                assertEquals((unix["nlink"] as Number).toInt(), metadata.linkCount)
                assertEquals((unix["size"] as Number).toLong(), metadata.size)
                assertEquals(before.accessTimeSeconds, metadata.accessTimeSeconds)
                assertEquals(before.accessTimeNanoseconds, metadata.accessTimeNanoseconds)
                assertEquals(before.modificationTimeSeconds, metadata.modificationTimeSeconds)
                assertEquals(before.modificationTimeNanoseconds, metadata.modificationTimeNanoseconds)
                assertEquals(before.changeTimeSeconds, metadata.changeTimeSeconds)
                assertEquals(before.changeTimeNanoseconds, metadata.changeTimeNanoseconds)
                assertEquals(before.accessTimeSeconds, LinuxFilesystemSyscalls.fileState(descriptor).accessTimeSeconds)
                assertEquals(before.accessTimeNanoseconds, LinuxFilesystemSyscalls.fileState(descriptor).accessTimeNanoseconds)
            }
        }
    }

    @Test
    fun `descriptor file state reports identity size and nanosecond timestamp changes`() {
        withLinuxDirectory("linux-syscall-file-state-") { path, directory ->
            Files.writeString(path.resolve("state"), "old")
            LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "state")!!.use { authorized ->
                val initial = LinuxFilesystemSyscalls.fileState(authorized)
                Files.writeString(path.resolve("state"), "a substantially longer payload")
                val changed = LinuxFilesystemSyscalls.fileState(authorized)
                assertEquals(authorized.identity, initial.identity)
                assertEquals(initial.identity, changed.identity)
                assertEquals(3L, initial.size)
                assertEquals("a substantially longer payload".length.toLong(), changed.size)
                assertTrue(initial.modificationTimeNanoseconds in 0 until 1_000_000_000)
                assertTrue(initial.changeTimeNanoseconds in 0 until 1_000_000_000)
                assertTrue(changed.modificationTimeNanoseconds in 0 until 1_000_000_000)
                assertTrue(changed.changeTimeNanoseconds in 0 until 1_000_000_000)
                assertTrue(initial.changeTimeSeconds != changed.changeTimeSeconds ||
                    initial.changeTimeNanoseconds != changed.changeTimeNanoseconds)
            }
        }
        assertEquals(8192L, boundedCopyReadRequest(Long.MAX_VALUE, 0, 8192))
        assertEquals(2L, boundedCopyReadRequest(1L, 0, 8192))
        assertEquals(1L, boundedCopyReadRequest(1L, 1, 8192))
    }

    @Test
    fun `descriptor statx file state decodes access time instead of birth time`() {
        withLinuxDirectory("linux-syscall-atime-decode-") { path, directory ->
            val file = path.resolve("atime")
            Files.writeString(file, "metadata-bound")
            val requested = java.time.Instant.ofEpochSecond(1_234_567_890L, 123_456_789)
            Files.setAttribute(file, "basic:lastAccessTime",
                java.nio.file.attribute.FileTime.from(requested), LinkOption.NOFOLLOW_LINKS)
            val expected = Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes::class.java,
                LinkOption.NOFOLLOW_LINKS).lastAccessTime().toInstant()

            LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "atime")!!.use { descriptor ->
                val state = LinuxFilesystemSyscalls.fileState(descriptor)
                assertEquals(expected.epochSecond, state.accessTimeSeconds)
                assertEquals(expected.nano, state.accessTimeNanoseconds)
            }
        }
    }

    @Test
    fun `descriptor access time restoration leaves committed mtime unchanged`() {
        withLinuxDirectory("linux-syscall-atime-restore-") { path, directory ->
            val file = path.resolve("atime")
            Files.writeString(file, "metadata-bound")
            LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "atime")!!.use { descriptor ->
                val before = LinuxFilesystemSyscalls.fileState(descriptor)
                val oldAtime = java.time.Instant.ofEpochSecond(1_234_567_890L, 123_456_789)
                LinuxFilesystemSyscalls.setAccessTime(descriptor, oldAtime.epochSecond, oldAtime.nano)
                val after = LinuxFilesystemSyscalls.fileState(descriptor)
                assertEquals(oldAtime.epochSecond, after.accessTimeSeconds)
                assertEquals(oldAtime.nano, after.accessTimeNanoseconds)
                assertEquals(before.modificationTimeSeconds, after.modificationTimeSeconds)
                assertEquals(before.modificationTimeNanoseconds, after.modificationTimeNanoseconds)
            }
        }
    }

    @Test
    fun `metadata neutral repair reads consume the complete bounded file`() {
        withLinuxDirectory("linux-syscall-atime-read-") { path, directory ->
            val file = path.resolve("content")
            val content = "complete bounded content".toByteArray()
            Files.write(file, content)
            val oldAtime = java.time.Instant.ofEpochSecond(1_234_567_890L, 123_456_789)
            Files.setAttribute(file, "basic:lastAccessTime", java.nio.file.attribute.FileTime.from(oldAtime), LinkOption.NOFOLLOW_LINKS)
            LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "content")!!.use { authorized ->
                val committedAtime = LinuxFilesystemSyscalls.fileState(authorized)
                LinuxFilesystemSyscalls.openReadableWithoutAtimeFrom(authorized).use { readable ->
                    assertContentEquals(content, LinuxFilesystemSyscalls.read(readable, content.size) { })
                }
                LinuxFilesystemSyscalls.openReadableWithoutAtimeFrom(authorized).use { readable ->
                    assertFailsWith<LinuxResourceLimitException> {
                        LinuxFilesystemSyscalls.read(readable, content.size - 1) { }
                    }
                }
                val after = LinuxFilesystemSyscalls.fileState(authorized)
                assertEquals(committedAtime.accessTimeSeconds, after.accessTimeSeconds)
                assertEquals(committedAtime.accessTimeNanoseconds, after.accessTimeNanoseconds)
            }
        }
    }

    @Test
    fun `symbolic links fifos and directories are rejected without blocking`() {
        withLinuxDirectory("linux-syscall-special-") { path, directory ->
            Files.writeString(path.resolve("target"), "regular")
            Files.createSymbolicLink(path.resolve("link"), Path.of("target"))
            Files.createDirectory(path.resolve("child"))
            createFifo(path.resolve("fifo"))

            listOf("link", "fifo", "child").forEach { name ->
                assertCompletesPromptly("inspect $name") {
                    assertFailsWith<IOException> {
                        LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, name)?.close()
                    }
                }
                LinuxFilesystemSyscalls.openPathAtOrNull(directory.fd, name)!!.use { authorized ->
                    assertCompletesPromptly("reopen $name for reading") {
                        assertFailsWith<IOException> {
                            LinuxFilesystemSyscalls.openReadableFrom(authorized).close()
                        }
                    }
                    assertCompletesPromptly("reopen $name for writing") {
                        assertFailsWith<IOException> {
                            LinuxFilesystemSyscalls.reopenWritable(authorized).close()
                        }
                    }
                    assertCompletesPromptly("reopen $name for reading and writing") {
                        assertFailsWith<IOException> {
                            LinuxFilesystemSyscalls.reopenReadWrite(authorized).close()
                        }
                    }
                }
            }
        }
    }

    @Test
    fun `exclusive locks expose a nonblocking deadline primitive and explicit unlock`() {
        withLinuxDirectory("linux-syscall-lock-") { _, directory ->
            LinuxFilesystemSyscalls.createRegularFile(directory.fd, "graph.lock", OWNER_READ_WRITE).use { first ->
                LinuxFilesystemSyscalls.openRegularFileAtOrNull(directory.fd, "graph.lock")!!.use { authorized ->
                    LinuxFilesystemSyscalls.reopenReadWrite(authorized).use { second ->
                        var firstLocked = false
                        var secondLocked = false
                        try {
                            assertTrue(LinuxFilesystemSyscalls.tryExclusiveLock(first))
                            firstLocked = true

                            assertFalse(LinuxFilesystemSyscalls.tryExclusiveLock(second))
                            assertFalse(tryUntil(second, Duration.ofMillis(25)))

                            LinuxFilesystemSyscalls.unlock(first)
                            firstLocked = false
                            assertTrue(LinuxFilesystemSyscalls.tryExclusiveLock(second))
                            secondLocked = true
                        } finally {
                            if (secondLocked) LinuxFilesystemSyscalls.unlock(second)
                            if (firstLocked) LinuxFilesystemSyscalls.unlock(first)
                        }
                    }
                }
            }
            LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, ".").use { first ->
                LinuxFilesystemSyscalls.openDirectoryAt(directory.fd, ".").use { second ->
                    assertTrue(LinuxFilesystemSyscalls.tryExclusiveLock(first))
                    try {
                        assertFalse(LinuxFilesystemSyscalls.tryExclusiveLock(second))
                    } finally {
                        LinuxFilesystemSyscalls.unlock(first)
                    }
                    assertTrue(LinuxFilesystemSyscalls.tryExclusiveLock(second))
                    LinuxFilesystemSyscalls.unlock(second)
                }
            }
        }
    }

    @Test
    fun `constrained root lookup admits only the reviewed native LP64 ABIs`() {
        for (architecture in listOf("amd64", "x86_64", "aarch64")) {
            assertTrue(LinuxFilesystemSyscalls.supportsConstrainedPathAbi("Linux", architecture, 8, 8))
            assertFalse(LinuxFilesystemSyscalls.supportsConstrainedPathAbi("Linux", architecture, 4, 4))
            assertFalse(LinuxFilesystemSyscalls.supportsConstrainedPathAbi("Linux", architecture, 8, 4))
        }
        assertFalse(LinuxFilesystemSyscalls.supportsConstrainedPathAbi("Linux", "x32", 8, 8))
        assertFalse(LinuxFilesystemSyscalls.supportsConstrainedPathAbi("Windows", "amd64", 8, 8))
    }

    @Test
    fun `constrained lookup retries share eight attempts and only ENOSYS selects fallback`() {
        var attempts = 0
        assertEquals(19L, LinuxFilesystemSyscalls.boundedConstrainedPathAttempt {
            attempts++
            if (attempts == 8) 19L to 0 else -1L to if (attempts % 2 == 0) 4 else 11
        })
        assertEquals(8, attempts)
        attempts = 0
        assertFailsWith<IOException> {
            LinuxFilesystemSyscalls.boundedConstrainedPathAttempt {
                attempts++
                -1L to if (attempts % 2 == 0) 4 else 11
            }
        }
        assertEquals(8, attempts)
        for (error in listOf(1, 2, 13, 18, 20, 22, 40, 7)) {
            attempts = 0
            val failure = assertFailsWith<LinuxSyscallException> {
                LinuxFilesystemSyscalls.boundedConstrainedPathAttempt { attempts++; -1L to error }
            }
            assertEquals(error, failure.errno)
            assertEquals(1, attempts)
        }
        attempts = 0
        assertNull(LinuxFilesystemSyscalls.boundedConstrainedPathAttempt { attempts++; -1L to 38 })
        assertEquals(1, attempts)
    }

    @Test
    fun `constrained root lookup preserves regular directory and final symlink descriptor kinds`() {
        // These native controls are deliberately not a fallback-as-pass: the required supported lane
        // must actually exercise openat2. Separate pure controls establish ENOSYS/ABI refusal behavior.
        val path = createTempDirectory(Files.createDirectories(Path.of("build")).toAbsolutePath(),
            "constrained-root-").normalize()
        try {
            Files.createDirectory(path.resolve("directory"))
            Files.writeString(path.resolve("regular"), "owned")
            Files.createSymbolicLink(path.resolve("link"), Path.of("regular"))
            Files.createSymbolicLink(path.resolve("ancestor"), Path.of("directory"))
            LinuxFilesystemSyscalls.openRoot(path).use { anchor ->
                for (name in listOf("regular", "directory", "link")) {
                    val opened = LinuxFilesystemSyscalls.openConstrainedPathAt(anchor, name)
                        ?: throw IOException("required constrained-lookup lane is unsupported")
                    opened.use {
                        val expected = LinuxFilesystemSyscalls.openPathAtOrNull(anchor.fd, name)!!
                        expected.use { original ->
                            assertEquals(original.identity.key, it.identity.key)
                            assertEquals(original.identity.mountId, it.identity.mountId)
                            assertEquals(name == "link", it.identity.isSymbolicLink)
                        }
                    }
                }
                // Kernel NO_SYMLINKS rejects an intermediate symlink; final O_PATH symlinks are
                // returned and must be rejected by the root-location identity/type guard.
                assertFailsWith<LinuxSyscallException> {
                    LinuxFilesystemSyscalls.openConstrainedPathAt(anchor, "ancestor/missing")
                }
                assertFailsWith<LinuxSyscallException> {
                    LinuxFilesystemSyscalls.openConstrainedPathAt(anchor, "missing")
                }
            }
        } finally {
            path.toFile().deleteRecursively()
        }
    }

    private interface TestStatVfsLibrary : com.sun.jna.Library {
        fun statvfs(path: String, statistics: LinuxFilesystemSyscalls.LinuxStatVfs): Int
    }

    private val testStatVfs: TestStatVfsLibrary by lazy {
        com.sun.jna.Native.load(com.sun.jna.Platform.C_LIBRARY_NAME, TestStatVfsLibrary::class.java)
    }

    /**
     * Production refuses filesystems without inode counters, so the capacity test needs a test root that has them.
     * Some local filesystems (btrfs) report `statvfs` `f_files == 0`; skip there, but never in CI, where the
     * repository-local test root must be on a filesystem that reports inodes.
     */
    private fun requireInodeCounters(path: Path) {
        val statistics = LinuxFilesystemSyscalls.LinuxStatVfs()
        assertEquals(0, testStatVfs.statvfs(path.toString(), statistics), "statvfs failed for the test root $path")
        statistics.read()
        if (statistics.totalInodes.toLong() != 0L) return
        val message = "test root $path is on a filesystem that reports zero total inodes (statvfs f_files == 0, " +
            "as btrfs does); production filesystem capacity reads refuse such counters"
        if (System.getenv("CI") == "true" || System.getenv("GITHUB_ACTIONS") == "true") {
            kotlin.test.fail("$message. CI must run this test on a filesystem that reports inode counters.")
        }
        org.junit.jupiter.api.Assumptions.assumeTrue(false, "$message; skipped outside CI (CI=true fails instead).")
    }

    @Test
    fun `unnamed temporary links through its own descriptor when AT_EMPTY_PATH is unavailable`() {
        val scratch = Files.createDirectories(Path.of("build/test-tmp").toAbsolutePath().normalize())
        val path = Files.createTempDirectory(scratch, "linux-tmpfile-link-").toRealPath()
        try {
            LinuxFilesystemSyscalls.openRoot(path).use { directory ->
                LinuxFilesystemSyscalls.createTemporaryAt(directory.fd).use { temporary ->
                    LinuxFilesystemSyscalls.write(temporary, byteArrayOf(1, 2, 3)) {}
                    val unnamed = LinuxFilesystemSyscalls.identity(temporary.fd)
                    assertEquals(0, unnamed.linkCount)
                    // Forces the pre-6.10 path: the fd's /proc magic link with AT_SYMLINK_FOLLOW.
                    LinuxFilesystemSyscalls.linkTemporaryAt(temporary, directory.fd, "linked", attemptEmptyPath = false)
                    LinuxFilesystemSyscalls.openPathAtOrNull(directory.fd, "linked")!!.use { named ->
                        assertEquals(unnamed.key, named.identity.key)
                    }
                    assertEquals(1, LinuxFilesystemSyscalls.identity(temporary.fd).linkCount)
                    assertContentEquals(byteArrayOf(1, 2, 3), Files.readAllBytes(path.resolve("linked")))
                    Files.write(path.resolve("taken"), byteArrayOf(9))
                    val conflict = assertFailsWith<LinuxSyscallException> {
                        LinuxFilesystemSyscalls.linkTemporaryAt(temporary, directory.fd, "taken", attemptEmptyPath = false)
                    }
                    assertEquals(17, conflict.errno, "the fallback link must never replace an existing name")
                    assertContentEquals(byteArrayOf(9), Files.readAllBytes(path.resolve("taken")))
                }
            }
        } finally {
            path.toFile().deleteRecursively()
        }
    }

    @Test
    fun `AT_EMPTY_PATH errno dispatch re-admits every attempt and reports both failures`() {
        val scratch = Files.createDirectories(Path.of("build/test-tmp").toAbsolutePath().normalize())
        val path = Files.createTempDirectory(scratch, "linux-tmpfile-dispatch-").toRealPath()
        try {
            LinuxFilesystemSyscalls.openRoot(path).use { directory ->
                fun link(name: String, results: List<Int>, admit: (Int) -> Unit = {}): Int {
                    val remaining = ArrayDeque(results)
                    var attempts = 0
                    LinuxFilesystemSyscalls.createTemporaryAt(directory.fd).use { temporary ->
                        LinuxFilesystemSyscalls.write(temporary, byteArrayOf(7)) {}
                        LinuxFilesystemSyscalls.linkTemporaryAt(temporary, directory.fd, name, attemptEmptyPath = true,
                            beforeAttempt = { admit(++attempts) }, emptyPathOverride = { remaining.removeFirstOrNull() })
                    }
                    return attempts
                }
                assertEquals(2, link("after-enoent", listOf(2)), "ENOENT enters the descriptor fallback")
                assertEquals(2, link("after-eperm", listOf(1)), "EPERM enters the descriptor fallback")
                assertEquals(3, link("after-eintr", listOf(4, 2)), "an EINTR retry is admitted before it starts")
                listOf("after-enoent", "after-eperm", "after-eintr").forEach { assertContentEquals(byteArrayOf(7), Files.readAllBytes(path.resolve(it))) }
                val other = assertFailsWith<LinuxSyscallException> { link("after-eacces", listOf(13)) }
                assertEquals(13, other.errno, "other AT_EMPTY_PATH failures never fall back")
                assertFailsWith<IllegalStateException> {
                    link("refused-fallback", listOf(2)) { attempt -> check(attempt < 2) { "admission lapsed" } }
                }
                Files.write(path.resolve("taken"), byteArrayOf(9))
                val both = assertFailsWith<LinuxSyscallException> { link("taken", listOf(2)) }
                assertEquals(17, both.errno)
                assertTrue(both.message.orEmpty().contains("/proc/self/fd") && both.message.orEmpty().contains("first failed with errno 2"),
                    both.message)
                assertEquals(listOf(2), both.suppressed.map { (it as LinuxSyscallException).errno })
                assertFalse(Files.exists(path.resolve("after-eacces")) || Files.exists(path.resolve("refused-fallback")))
                assertContentEquals(byteArrayOf(9), Files.readAllBytes(path.resolve("taken")))
            }
        } finally {
            path.toFile().deleteRecursively()
        }
    }

    @Test
    fun `missing O_TMPFILE support names the filesystem requirement`() {
        for (errno in listOf(95, 21)) {
            val mapped = LinuxFilesystemSyscalls.unnamedTemporaryFailure(LinuxSyscallException("create secure unnamed temporary file", errno))
            assertEquals(errno, mapped.errno)
            assertTrue(mapped.message.orEmpty().contains("must support O_TMPFILE"), mapped.message)
        }
        val other = LinuxSyscallException("create secure unnamed temporary file", 13)
        assertTrue(LinuxFilesystemSyscalls.unnamedTemporaryFailure(other) === other)
    }

    private fun withLinuxDirectory(prefix: String, action: (Path, LinuxDescriptor) -> Unit) {
        val path = createTempDirectory(prefix).toAbsolutePath().normalize()
        try {
            LinuxFilesystemSyscalls.requireSupported(path)
            LinuxFilesystemSyscalls.openRoot(path).use { directory -> action(path, directory) }
        } finally {
            path.toFile().deleteRecursively()
        }
    }

    private fun createFifo(path: Path) {
        val process = ProcessBuilder("mkfifo", path.toString()).redirectErrorStream(true).start()
        val completed = process.waitFor(5, TimeUnit.SECONDS)
        if (!completed) process.destroyForcibly()
        assertTrue(completed, "mkfifo did not complete")
        assertEquals(0, process.exitValue(), process.inputStream.bufferedReader().readText())
    }

    private fun assertCompletesPromptly(operation: String, action: () -> Unit) {
        val started = System.nanoTime()
        action()
        val elapsed = Duration.ofNanos(System.nanoTime() - started)
        assertTrue(elapsed < Duration.ofSeconds(2), "$operation blocked for $elapsed")
    }

    private fun tryUntil(descriptor: LinuxDescriptor, wait: Duration): Boolean {
        val deadline = System.nanoTime() + wait.toNanos()
        do {
            if (LinuxFilesystemSyscalls.tryExclusiveLock(descriptor)) return true
            Thread.sleep(1)
        } while (System.nanoTime() < deadline)
        return false
    }

    private companion object {
        const val OWNER_READ_WRITE = 0x180 // 0600
    }
}
