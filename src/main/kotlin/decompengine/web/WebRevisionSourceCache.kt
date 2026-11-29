package decompengine.web

import decompengine.acp.LinuxFileIdentity
import decompengine.repair.StableRegularFile

internal data class WebSourceFileBinding(val identity: LinuxFileIdentity, val size: Int, val sha256: String)

/** The pinned reader supplies the digest of these exact bytes. Retain only its receipt. */
internal fun StableRegularFile.sourceBinding() = WebSourceFileBinding(identity, bytes.size, sha256)

/**
 * Access is serialized by WebSourceCatalogEvidence's capture admission. Both the 2-entry LRU
 * and the 64 MiB projection budget apply. Charge UTF-16 payloads plus conservative allowances
 * for objects, strings, collections, hash table slots, and selector indices. No bodies are retained.
 */
internal class WebRevisionSourceCache(private val capacity: Int = 2, private val byteBudget: Long = 64L * 1024 * 1024) {
    init { require(capacity >= 0 && byteBudget >= 0) }

    // The snapshot contains the revision reference and facts derived from the authenticated metadata
    // bytes. Filesystem identities are lookup receipts only. Even if an inode is reused with identical
    // bytes, the projection is identical and the post-read checks use the current captures. The full
    // reference keys all attempt-specific state, including attemptVersion and the sidecar commitment.
    data class Key(val reference: WebRevisionSourceReference, val input: WebSourceFileBinding,
        val manifest: WebSourceFileBinding, val descriptor: WebSourceFileBinding)

    private class Entry(val snapshot: WebRevisionSourceSnapshot, val bytes: Long)
    private val entries = LinkedHashMap<Key, Entry>(4, 0.75f, true)

    operator fun get(key: Key): WebRevisionSourceSnapshot? = entries[key]?.snapshot

    fun retain(key: Key, snapshot: WebRevisionSourceSnapshot) {
        if (entries.containsKey(key)) return
        val bytes = retainedBytes(snapshot)
        if (bytes > byteBudget) return
        entries[key] = Entry(snapshot, bytes)
        while (entries.size > capacity || entries.values.sumOf { it.bytes } > byteBudget) {
            entries.remove(entries.keys.first())
        }
    }

    companion object {
        internal fun retainedBytes(snapshot: WebRevisionSourceSnapshot): Long {
            val ref = snapshot.reference
            return 4096L + 2L * (ref.jobId.length + ref.runId.length + ref.revisionId.length + ref.attemptVersion.length) +
                snapshot.files.sumOf { file ->
                    val e = file.evidence
                    1024L + 2L * (e.path.length + e.generator.length + e.sha256.length + (e.promptSha256?.length ?: 0)) +
                        e.entityIds.sumOf { 96L + 2L * it.length }
                }
        }
    }
}
