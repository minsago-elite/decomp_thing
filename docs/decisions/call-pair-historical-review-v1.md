# Historical GCC call-pair review: source audit and bounded design

**For #2145, applying [the settled decision in #2123 comment 7891697223](https://github.com/minsago-elite/decomp_thing/issues/2123#issuecomment-7891697223).** This records a source audit and diagnostic design only. It adds no observations, labels, scores, verdict, W, selection, commitment, packet, or reviewer result. Historical v2 is unchanged. Every historical `cpe-v1` label, metric, verdict and eligibility claim remains withheld under the frozen [cpe-v1 decision](call-pair-evaluation-v1.md).

## 1. Pinned evidence and reproducible checks

The [replay inventory](../../benchmarks/call-pairs/replay/inventory.json) is v1 for study snapshot `b9a64e8336236a4456f777a8b3e0f7ca9e4ef22d`, tree `658f7153e6010890f9c390fa354a04459051c116`. Its raw JSON SHA-256 is `c0db9047ad783fd8eb1c4cac65e4bee143b3c12acfd65ec1c059d1bed86c2d34`; its canonical-JSON SHA-256 is `3159a7bf1bb0cd5da2ea3c902152d94b2f576c77b661522df3fd18a75a29a30d`. It pins 55 relative paths / 51,184,548 stored bytes, including the 2,349,296-byte stripped twin (`3c0cfef73a02b06b40456e89d9d9e33727144c2f473b8b7256b361a7699d48a4`) and 20,713,760-byte rich twin (`8009c7cfc4f66017aa932d86a6d4ec7f374e6ab7a01b3ef5ab3d2fcc78c2378b`). Stored and decoded commitments are checked where applicable. The inventory pins inputs and points to required historical Git objects; it does not embed the full history. Follow its [instructions](../../benchmarks/call-pairs/replay/README.md) to make the machine producer history available locally.

Capture identities are distinct. GCC upstream is release 16.2.0, commit `78d4ac73dd391005b895a6148cd9831e28e1208b`, signed tag object `1831ac03fd08e3400c16b29f21762e6b326a618d`; the source lock binds its tarball. The driver build record pins `linux/amd64` image `sha256:510c510f300d811df22c7769633575a94939073b529a73125bf96cfb96dc7248`, GCC 16.2.0 and GNU Binutils 2.44. The artifact manifest is [oracle-manifest.json](../../oracle/gcc/16.2.0/oracle-manifest.json), SHA-256 `c9e21c5a6422c65572ee4c4de5578107b82ae92b6730536c4fc76490fe2ecad9`.

The historical model is 7,634,939 bytes, SHA-256 `0c6814473ef9e05d5b9f77c3fea837bc16e0812c4bb0c2e273bd5d695736f379`; its binding identifies a 136,177-byte full-mode builder, SHA-256 `854b7635c28dcb226e0fbe24b879c2f377c6b682496131254a985270dfc4fd29`, and receipt-lineage digest `d74f6e5c58a94c3f36ad3c29f03cd00d41493412086cee3b40db4d1c03dc58c5`. The binding and qualification identify this capture, but the inspected inventory does not authenticate a source commit/tree or host resource envelope for that builder. The separate selected-function model digest `0c8f89f9346782f4bcc9ee4d421200aa7ba29122ce762eb4b267b64b0496d1c1` is not a substitute.

The machine component is a separate capture from producer commit `98597c5f1c2c5865d75a1338761af1715bc8ce77`, tree `7dc2316e9f0d8d4a014feed10e4a0892c3ec7af5`. Its request binds the rich ELF (SHA-256 `8009c7cfc4f66017aa932d86a6d4ec7f374e6ab7a01b3ef5ab3d2fcc78c2378b`), canonical function oracle (12,558,460 bytes, SHA-256 `b49b8a72a96580bd8727d9dc530753f40f78185a656f472ebe83a7a1f6fc9aae`) and manifest (SHA-256 `c9e21c5a6422c65572ee4c4de5578107b82ae92b6730536c4fc76490fe2ecad9`); it also pins the bundled decoder, bridge, bundle manifest and producer JAR digest. The compressed report decodes to 19,116,784 bytes, SHA-256 `d9afc3bbdfff322e5d1112d77a7dce23c033d05642ff1cb03e934660a7a3110e`. The JAR digest is a build observation, not source-to-binary attestation; exact producer JVM and peak memory are unverified. The evidence manifest and component verifier bind the retained request, report, source blobs and producer Git tree. Per #2131, this component evidence reproduces positive witnesses, not absence completeness. The optional external component is a separate producer and does not support internal call-pair labels. See [#2131](https://github.com/minsago-elite/decomp_thing/issues/2131) and the [inventory's capture identities](../../benchmarks/call-pairs/replay/README.md).

Run from repository root on Linux x86-64. Each replay writes to a fresh directory under ignored `build/`; compare the measurement digest, which remains stable when local Git-object availability differs. The complete report digest may differ because it records availability.

```sh
mkdir -p build/tmp build/cache
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1 GH_PAGER=cat PAGER=cat

python3 -B benchmarks/call-pairs/replay/verify_inventory.py
python3 -B scripts/verify-machine-call-component-evidence.py \
  oracle/gcc/16.2.0/machine-call-component-v1/evidence.json

run_one() {
  out=$(mktemp -d build/call-pair-audit.XXXXXX)
  python3 -B oracle/gcc/call_pair_development.py \
    --output "$out/report.json" | tee "$out/summary.txt"
  grep '^measurementSha256 ' "$out/summary.txt"
}
run_one
run_one
```

The expected measurement digest is `c3af1aeff305184188201c64af3561f23332e02caac3dc011b53a1251865e772`. Inventory and machine checks reported their retained commitments and 15,376 sites, of which 11,174 are positive internal sites and 4,202 unresolved. Historical v2 reproduced 8,905 recovered pairs (5,536 matched, 1,358 unknown, zero demonstrated fabricated, 2,011 excluded), 6,894 eligible, no missed known positives, and ten tail-marked reference pairs. These are historical-v2 populations and claims, not cpe-v1 evidence.

### Independently counted DWARF fields

Requirements: GNU `readelf`, Python 3.12+ and `pyelftools==0.33`. Both readers below count only `DW_TAG_call_site` and `DW_TAG_GNU_call_site` DIEs; both count 18 true tail flags. The Python and GNU readers are separate implementations.

```sh
python3 -B - <<'PY'
from elftools.elf.elffile import ELFFile
path = "oracle/gcc/16.2.0/artifacts/gcc-driver.full"
with open(path, "rb") as stream:
    dwarf = ELFFile(stream).get_dwarf_info()
    sites = [die for cu in dwarf.iter_CUs() for die in cu.iter_DIEs()
             if die.tag in {"DW_TAG_call_site", "DW_TAG_GNU_call_site"}]
    keys = ("DW_AT_call_tail_call", "DW_AT_GNU_tail_call")
    tails = sum(any(k in die.attributes and die.attributes[k].value for k in keys)
                for die in sites)
    print(f"sites={len(sites)} return_pc={sum('DW_AT_call_return_pc' in d.attributes for d in sites)} "
          f"call_pc={sum('DW_AT_call_pc' in d.attributes for d in sites)} true_tail={tails}")
PY

python3 -B - <<'PY'
import re, subprocess
path = "oracle/gcc/16.2.0/artifacts/gcc-driver.full"
text = subprocess.check_output(["readelf", "--debug-dump=info", path], text=True)
# Parse each DIE header and count only attributes before the next DIE.
rows = []
current = None
for line in text.splitlines():
    die = re.match(r"^\s*<(\d+)><[0-9a-f]+>:\s+Abbrev Number:.*\((DW_TAG_[^)]+)\)", line)
    if die:
        depth, tag = int(die.group(1)), die.group(2)
        if current is not None and depth <= current["depth"]:
            rows.append(current["attrs"])
            current = None
        if tag in {"DW_TAG_call_site", "DW_TAG_GNU_call_site"}:
            current = {"depth": depth, "attrs": []}
        continue
    if current is not None:
        attr = re.search(r"DW_AT_([A-Za-z0-9_]+):\s*(.*)$", line)
        if attr:
            current["attrs"].append((attr.group(1), attr.group(2)))
if current is not None:
    rows.append(current["attrs"])
tail_names = {"call_tail_call", "GNU_call_tail_call"}
print("sites=%d return_pc=%d call_pc=%d true_tail=%d" % (
    len(rows), sum(any(k == "call_return_pc" for k, _ in row) for row in rows),
    sum(any(k == "call_pc" for k, _ in row) for row in rows),
    sum(any(k in tail_names and value.strip() in {"1", "true"}
            for k, value in row) for row in rows)))
PY
```

The retained-file count is 15,591 call-site DIEs, all with `DW_AT_call_return_pc`, none with `DW_AT_call_pc`, and 18 true tail flags. A return coordinate is not an instruction coordinate. The historical model contains 8,905 string-only function call entries: they have no site coordinates or transfer kinds. That cannot be associated one-to-one with the machine component's distinct population of 15,376 sites.

## 2. Source audit and evidence limits

The pinned files preserve both twins, manifest, canonical function oracle, historical model/binding/qualification/score, machine request/evidence/report and component source blobs. The inventory retains symbol, range and unwind metadata. The machine report has positive sites, unresolved sites, caller roots, extents, coordinates, fall-throughs and target identities. Those records support bounded byte and metadata observations, not exhaustive ownership or all-calls completeness.

The published cross-check in [#2145 comment 7891821817](https://github.com/minsago-elite/decomp_thing/issues/2145#issuecomment-7891821817) reports that the rich ELF `.symtab` has 3,920 `FUNC` entries. Of 149 size-zero entries, 143 are undefined (`UND`) and six are defined in sections; 149 is not a count of local routines without extents. There are 3,419 frame-description entries. Both twins retain eight `.rela.dyn` and 149 `.rela.plt` records; none of their starting offsets fell in executable load segments in the pyelftools check, and neither has `.rela.text`. This does not identify instruction boundaries or establish per-observation byte stability. The 98 paths under the snapshot profile had no standalone `.s`, `.o`, `.map` or `.lst` files, including gzip variants. This filename search does not rule out other records or material outside inspected sources. The assembly fixture covers driver behavior only. No historical case was selected, reviewed or classified.

A new build cannot repair missing evidence for the measured link: it can change bytes, layout, optimization and ownership. Reopening requires newly located, authenticated same-link evidence, or a versioned independent examination of the original final bytes, that establishes supported ranges, complete ownership and compiler evidence of all relevant calls. It must bind to this exact image and be independent of tested recovery and shared decoder. Matching endpoints, symbols, ranges, FDEs, relocations, source identity or shared decoder agreement cannot establish that relation. #2131's machine evidence has `negativeCompleteness=false` and `complete=false`.

## 3. Scoped observations and eligibility

Define each domain from the exact image digest and independently supported caller ranges, before examining tested recovery, Ghidra output or typed call-site records. Keep range lists and their digest explicit. Two domains differing by one range are different domains. For example, `D1={ [0x1000,0x1100) }` and `D2={ [0x1000,0x1100), [0x1200,0x1210) }` cannot share an absence claim. Embedded bytes do not prove an instruction: if `e8 01 00 00 00` occurs at offset `0x1042` inside an instruction beginning at `0x1040`, it is not a candidate absent a whole-instruction boundary. Unresolved potential encodings or unknown ownership defeat a scoped absence claim.

Affirmative call-candidate observations and other-transfer observations may co-occur at distinct sites. For example, a call at `0x1040` and an indirect jump at `0x1080` are both retained in the same domain. A no-candidate observation cannot co-occur with a confirmed call candidate for the same complete domain and exact target. For positive concordance, both reviewers must identify the same instruction offset and independently replay the same exact destination from stable bytes; an endpoint match alone is insufficient. For a negative, both must establish the same complete domain and exhaustive supported encoding search. Keep each question separate and abstain where evidence is incomplete or conflicting.

A positive requires strict image and range linkage, a replayable whole instruction, independently recomputed destination, independent non-Ghidra boundary check, typed bidirectional caller/callee association, complete caller ownership, and compiler evidence supporting the relevant all-calls scope. A pair endpoint, return PC, disputed owner, or two outputs from a shared decoder meets none of these requirements by itself. An unsubmitted response form is **missing**; a submitted response that explicitly declines or cannot decide is **abstention**. Preserve both original forms and cross-tabulate missing, abstaining, discordant and unsupported outcomes; do not use majority or extrapolate one reviewed label to another pair.

## 4. Proposed diagnostic frame and execution limits

The settled decision in [#2123 comment 7891697223](https://github.com/minsago-elite/decomp_thing/issues/2123#issuecomment-7891697223) specifies a frame of 8,936 directed keys, sorted by `(caller RVA, callee RVA)`. Each key gets one 16-byte unsigned big-endian OS-random priority in a single witnessed post-registration draw. Retain and commit the entire tape before selection; collisions stop the draw, with no redraw, replacement or outcome-dependent stopping. This is a design, not registration.

All five allocations use the first endpoint's root flags, ordered `neither / ownership only / traversal only / both / no root`:

| Allocation stratum | Root-flag counts | Population | Allocation |
| --- | ---: | ---: | ---: |
| Machine outside recovery | (4, 0, 27, 0, 0) | 31 | 31 (census) |
| Machine with historic unknown | (724, 0, 353, 0, 0) | 1,077 | 1,077 (census) |
| Witnessed known | (4,548, 0, 761, 0, 0) | 5,309 | 128; `min(N,64)` per caller-flag cell |
| Unwitnessed known | (0, 0, 227, 0, 0) | 227 | 64; `min(N,64)` per caller-flag cell |
| Unwitnessed unknown | (36, 1, 244, 0, 0) | 281 | 101; `min(N,64)` per caller-flag cell |
| Separate excluded | (1,498, 1, 506, 0, 6) | 2,011 | 77 across 13 occupied reason-combination × caller-flag strata; `min(N,8)` per cell |

The first five populations total 6,925, and the separate excluded population is 2,011, giving 8,936 = 6,925 + 2,011. The first two allocations census 1,108; the remaining main allocations total 293, so the main selected total is 1,401. The separate excluded allocation adds 77, for 1,478 selected keys. Its 13 occupied cells retain empty-cell reporting; a rate for an empty cell is undefined. The main and diagnostic forms total 2,956. The stipulated first witnessed tape is 142,976 bytes. Keep rootless exclusions visible. Choose lowest per-cell priorities, retain n/N, N/n, repeated-caller counts and every failed attempt.

Six indicators apply across four partially sampled main cells: original agreement, substantive conflict, explicit abstention, corroborated call candidate, corroborated scoped no-candidate, and corroborated other transfer. The proposed simultaneous threshold is `1/960` for 24 indicator × cell checks using exact hypergeometric tails. Envelope all feasible completions of unavailable responses; census cells retain completion uncertainty. Operational missingness and exclusions are descriptive. Empty-cell rates are undefined; do not report population inference unless responses are fixed and selection-independent.

**Hypothetical arithmetic control only:** with `N=4,548`, `n=64`, 58 observed events and four unavailable responses, the stipulated finite-population interval is 3,390–4,544 after completion bounds. The decision records 6,160 coverage checks and 21,210 missing-response envelopes for J=24. No corpus observations are inputs to those controls.

## 5. Review boundary and controls

Any future reviewer qualification requires two model families, disclosed identities and prior exposure, auditable isolation and permitted custody; it establishes no human or external independence. Sessions receive one fresh packet without repository, tools, network, memory, labels, paths, crosswalk or other opinions. Retain request/response hashes and restricted custody logs; test structural leakage by permuting hidden labels. Six unseen balanced controls and six masked sentinels per reviewer are instrument checks, not error-rate estimates. Stop before selection if source evidence, frame, isolation, authority, capacity, qualification or controls fail. An unblinded mechanical census cannot satisfy blinded agreement or adjudication criteria and cannot promote labels or metrics.

Worked controls: (1) a different image or range digest is a domain mismatch and must abstain; (2) the embedded byte pattern at `0x1042` inside the instruction starting `0x1040` is rejected; (3) the call at `0x1040` and transfer at `0x1080` co-occur; (4) a submitted form that declines is abstention, while a form never submitted is missing; (5) valid endpoints alone do not grant historical `cpe-v1` eligibility—even if both endpoints are valid, eligibility is withheld absent strict linkage, typed bidirectional association, complete ownership and compiler evidence; (6) conflicting positive and no-candidate claims for one complete domain and target remain a conflict and abstain, never a majority decision. These controls do not weaken [#2122](https://github.com/minsago-elite/decomp_thing/issues/2122).

For durable criteria mapping, see [#2146](https://github.com/minsago-elite/decomp_thing/issues/2146), [#2147](https://github.com/minsago-elite/decomp_thing/issues/2147), [#2148](https://github.com/minsago-elite/decomp_thing/issues/2148) and [#2149](https://github.com/minsago-elite/decomp_thing/issues/2149). This document makes no claim about their current execution status. It authorizes no live registration, ranking, real-case inspection, new pair observation, capture or holdout work. No review, selection or classification was performed here.

The audit changes no historical scorer, capture, authenticated oracle boundary, production gate or bundled isolated Ghidra worker design. Production analysis uses bundled Ghidra Java APIs, without requiring `GHIDRA_HOME` or external `analyzeHeadless`. No binaries, derived records, crosswalks, private paths, response material or holdout information are published.
