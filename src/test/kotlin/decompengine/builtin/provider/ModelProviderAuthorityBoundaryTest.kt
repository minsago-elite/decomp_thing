package decompengine.builtin.provider

import java.io.DataInputStream
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*

/**
 * Regression gate on the actual compiled production package, not imports or a list of adapter
 * filenames. Providers are trusted in-process transport implementations, not a JVM sandbox for
 * hostile third-party plugins. A new dependency outside this data/transport surface needs review.
 */
class ModelProviderAuthorityBoundaryTest {
    @Test fun `compiled provider package has only data and transport dependencies`() {
        val root = Path.of(ModelProvider::class.java.protectionDomain.codeSource.location.toURI())
        val pkg = root.resolve("decompengine/builtin/provider")
        val classes = Files.walk(pkg).use { paths ->
            paths.filter { Files.isRegularFile(it) && it.toString().endsWith(".class") }.toList()
        }
        assertTrue(classes.any { it.fileName.toString() == "OpenAiCompatibleModelProvider.class" })
        assertTrue(classes.any { it.fileName.toString() == "ModelProvider.class" })
        for (file in classes) {
            val references = Files.newInputStream(file).use { ConstantPool(DataInputStream(it)) }
            for (type in references.types()) {
                assertTrue(allowedType(type), "${file.fileName}: unapproved dependency $type")
            }
            for ((owner, name) in references.members()) {
                assertTrue(allowedMember(owner, name), "${file.fileName}: unapproved member $owner.$name")
            }
        }
    }

    @Test fun `boundary rules reject host authority and reflective entry points`() {
        for (type in listOf("java/nio/file/Files", "java/io/File", "java/lang/ProcessBuilder", "java/lang/Runtime",
            "kotlin/io/FilesKt", "java/util/zip/ZipFile", "java/util/logging/FileHandler", "decompengine/builtin/BuiltinToolSession", "decompengine/acp/AcpFilesystemBroker",
            "decompengine/acp/AcpTerminalBroker", "com/sun/jna/Native", "java/lang/reflect/Method")) {
            assertFalse(allowedType(type), type)
        }
        assertFalse(allowedMember("java/lang/Class", "forName"))
        assertFalse(allowedMember("java/lang/System", "load"))
        assertFalse(allowedMember("java/net/http/HttpRequest\$BodyPublishers", "ofFile"))
    }

    private fun allowedType(type: String): Boolean = when {
        type.startsWith("decompengine/builtin/provider/") -> true
        type in setOf("decompengine/agent/AgentCancellation", "decompengine/agent/AgentCancellation\$Companion") -> true
        type.startsWith("kotlinx/serialization/json/") -> true
        type.startsWith("com/fasterxml/jackson/core/") -> true
        type.startsWith("kotlin/io/") -> type == "kotlin/io/CloseableKt"
        type.startsWith("kotlin/reflect/") -> type in setOf("kotlin/reflect/KClass", "kotlin/reflect/KDeclarationContainer")
        type.startsWith("kotlin/system/") -> false
        type.startsWith("kotlin/") -> true
        type.startsWith("java/lang/reflect/") -> false
        type.startsWith("java/lang/invoke/") -> type in setOf(
            "java/lang/invoke/MethodHandles", "java/lang/invoke/MethodHandles\$Lookup", "java/lang/invoke/MethodType",
            "java/lang/invoke/CallSite", "java/lang/invoke/MethodHandle", "java/lang/invoke/LambdaMetafactory",
            "java/lang/invoke/StringConcatFactory",
        )
        type.startsWith("java/lang/") -> type.substringAfterLast('/') in setOf(
            "Object", "Class", "String", "StringBuilder", "CharSequence", "Character", "Number", "Integer",
            "Long", "Boolean", "Byte", "Short", "Double", "Float", "Enum", "Math", "Comparable", "Iterable",
            "AutoCloseable", "Throwable", "Exception", "RuntimeException", "IllegalArgumentException",
            "IllegalStateException", "InterruptedException", "ArithmeticException", "System", "Thread", "Void", "Error", "AssertionError",
            "NullPointerException", "IndexOutOfBoundsException", "UnsupportedOperationException",
        )
        type.startsWith("java/io/") -> type in setOf("java/io/ByteArrayOutputStream", "java/io/OutputStream",
            "java/io/Closeable", "java/io/IOException", "java/io/Serializable")
        type.startsWith("java/nio/charset/") -> true
        type in setOf("java/nio/ByteBuffer", "java/nio/Buffer", "java/nio/CharBuffer") -> true
        type.startsWith("java/net/http/") || type == "java/net/URI" -> true
        type.startsWith("java/time/") -> true
        type == "java/security/MessageDigest" -> true
        type.startsWith("java/util/concurrent/") || type.startsWith("java/util/regex/") -> true
        type.startsWith("java/util/") -> type.substringAfterLast('/') in setOf(
            "ArrayList", "Arrays", "Collection", "Collections", "Comparator", "Iterator", "List", "Locale",
            "Map", "Map\$Entry", "Optional", "Set", "SortedMap",
        )
        else -> false
    }

    private fun allowedMember(owner: String, name: String): Boolean = when (owner) {
        "java/lang/System" -> name in setOf("nanoTime", "currentTimeMillis", "arraycopy")
        "java/lang/Class" -> name in setOf("getName", "getSimpleName", "isInstance", "cast", "desiredAssertionStatus")
        "java/lang/Thread" -> name in setOf("currentThread", "isInterrupted", "interrupt")
        "java/lang/invoke/LambdaMetafactory" -> name in setOf("metafactory", "altMetafactory")
        "java/lang/invoke/StringConcatFactory" -> name in setOf("makeConcat", "makeConcatWithConstants")
        "kotlin/jvm/internal/Reflection" -> name in setOf("getOrCreateKotlinClass", "getOrCreateKotlinPackage")
        else -> !owner.startsWith("java/lang/invoke/") && name !in setOf("ofFile", "ofFileDownload", "loadLibrary")
    }

    // Class and member references include descriptors (e.g. Path in an HTTP file-body publisher),
    // so fully qualified calls and Kotlin extension calls cannot bypass the dependency check.
    private class ConstantPool(input: DataInputStream) {
        private val entries: Array<Entry?>
        private data class Entry(val tag: Int, val a: Int = 0, val b: Int = 0, val text: String? = null)
        init {
            check(input.readInt() == 0xCAFEBABE.toInt())
            input.readUnsignedShort(); input.readUnsignedShort()
            entries = arrayOfNulls(input.readUnsignedShort())
            var index = 1
            while (index < entries.size) {
                val tag = input.readUnsignedByte()
                entries[index] = when (tag) {
                    1 -> Entry(tag, text = input.readUTF())
                    3, 4 -> { input.readInt(); Entry(tag) }
                    5, 6 -> { input.readLong(); index++; Entry(tag) }
                    7, 8, 16, 19, 20 -> Entry(tag, input.readUnsignedShort())
                    9, 10, 11, 12, 17, 18 -> Entry(tag, input.readUnsignedShort(), input.readUnsignedShort())
                    15 -> Entry(tag, input.readUnsignedByte(), input.readUnsignedShort())
                    else -> error("Unknown constant-pool tag $tag")
                }
                index++
            }
        }
        private fun text(index: Int) = checkNotNull(entries[index]?.text)
        private fun className(index: Int) = text(checkNotNull(entries[index]).a)
        private fun descriptorTypes(descriptor: String) =
            Regex("L([a-z][A-Za-z0-9_/\$]+);").findAll(descriptor).map { it.groupValues[1] }
        fun types(): Set<String> = buildSet {
            entries.filterNotNull().forEach { entry ->
                when (entry.tag) {
                    7 -> {
                        val name = text(entry.a)
                        if (name.startsWith("[")) addAll(descriptorTypes(name)) else add(name)
                    }
                    12 -> addAll(descriptorTypes(text(entry.b)))
                    16 -> addAll(descriptorTypes(text(entry.a)))
                }
            }
        }
        fun members(): List<Pair<String, String>> = entries.filterNotNull().filter { it.tag in 9..11 }.map {
            className(it.a) to text(checkNotNull(entries[it.b]).a)
        }
    }
}
