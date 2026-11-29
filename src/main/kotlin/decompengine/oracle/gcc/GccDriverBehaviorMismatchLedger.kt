package decompengine.oracle.gcc

import decompengine.oracle.behavior.BehaviorRevisionArchivedInputsV1
import decompengine.oracle.behavior.BehaviorRevisionMismatchLedgerProfileV1
import java.nio.file.Path

/**
 * GCC 16.2.0 driver pins for the program-neutral revision mismatch ledger. The digests are the
 * retained `oracle/gcc/16.2.0` identities already bound by `release-evidence-contract.json`; the
 * identity domain, prefix and release module reproduce the rule retained for issue #717.
 */
object GccDriverBehaviorMismatchLedger {
    val profile = BehaviorRevisionMismatchLedgerProfileV1(
        profileId = "gcc-16-2-0-driver-behavior",
        releaseModule = "driver-release",
        mismatchIdDomain = "decomp-gcc-mismatch-v1",
        mismatchIdPrefix = "gcc-mismatch-",
        oracleId = "gcc-driver-16.2.0",
        oracleSourceRevision = "78d4ac73dd391005b895a6148cd9831e28e1208b",
        corpusSha256 = "bcc1a14ca8c54f94106c943f0bc5698cb9af3151b7bf20a49ae3c8828baaad0e",
        referenceReportSha256 = "9dcf787aea232615a1ff8721144b86bc1f5e9a2a7068fa9e9280db0bc4ad6803",
        supportingInputSha256 = mapOf(
            "source-lock" to "e2930ecc9748b40e56d6fe09dbe88f21f735953d4e6da50403f2cc0aa5b650cc",
            "oracle-manifest" to "c9e21c5a6422c65572ee4c4de5578107b82ae92b6730536c4fc76490fe2ecad9",
            "build-record" to "f91a68ffde054b9598cba8506bbf6b3b373b35b8680fddb54f76bffa9db23637",
        ),
    )

    /**
     * The identity of the aggregate blocker that stands while no candidate observation exists.
     * It is the same rule applied to the whole required case set, so the retained pre-candidate
     * record and every later per-case mismatch share one identity scheme.
     */
    val missingCandidateEvidenceMismatchId: String = profile.mismatchId("all-required-cases", "candidate-observation")

    /** The archived inputs as laid out in a retained `oracle/gcc/16.2.0` profile directory. */
    fun archivedInputs(profileDirectory: Path): BehaviorRevisionArchivedInputsV1 = BehaviorRevisionArchivedInputsV1(
        corpus = profileDirectory.resolve("behavior-corpus.json"),
        referenceReport = profileDirectory.resolve("behavior-corpus-evidence.json"),
        supporting = mapOf(
            "source-lock" to profileDirectory.resolve("source-lock.json"),
            "oracle-manifest" to profileDirectory.resolve("oracle-manifest.json"),
            "build-record" to profileDirectory.resolve("build-record.json"),
        ),
    )
}
