# Historical GCC call-pair review and source audit

**Decision for [#2145](https://github.com/minsago-elite/decomp_thing/issues/2145).** The [historical review decision](https://github.com/minsago-elite/decomp_thing/issues/2123#issuecomment-7891697223) permits scoped observations about retained bytes. It leaves historical v2 unchanged. The evidence lacks the verified function inventory, prospective prediction and reference seals, and typed site associations required by [cpe-v1](call-pair-evaluation-v1.md). Withhold every historical cpe-v1 label, score, verdict and additional-positive set `W`. This audit precedes registration and case selection.

## 1. Pinned evidence and reproducible checks

The [replay inventory](../../benchmarks/call-pairs/replay/inventory.json) is v1 for study snapshot `b9a64e8336236a4456f777a8b3e0f7ca9e4ef22d`, tree `658f7153e6010890f9c390fa354a04459051c116`. Its raw JSON SHA-256 is `c0db9047ad783fd8eb1c4cac65e4bee143b3c12acfd65ec1c059d1bed86c2d34`. Its canonical-JSON SHA-256 is `3159a7bf1bb0cd5da2ea3c902152d94b2f576c77b661522df3fd18a75a29a30d`. It pins 55 relative paths totaling 51,184,548 stored bytes, including the 2,349,296-byte stripped twin (`3c0cfef73a02b06b40456e89d9d9e33727144c2f473b8b7256b361a7699d48a4`) and 20,713,760-byte rich twin (`8009c7cfc4f66017aa932d86a6d4ec7f374e6ab7a01b3ef5ab3d2fcc78c2378b`). Stored and decoded commitments are checked where applicable. The inventory pins inputs and points to required historical Git objects. Full history lives outside the inventory. Follow its [instructions](../../benchmarks/call-pairs/replay/README.md) to make the machine producer history available locally.

Capture identities are distinct. GCC upstream is release 16.2.0, commit `78d4ac73dd391005b895a6148cd9831e28e1208b`, signed tag object `1831ac03fd08e3400c16b29f21762e6b326a618d`. The [source lock](../../oracle/gcc/16.2.0/source-lock.json) binds its tarball. The [driver build record](../../oracle/gcc/16.2.0/build-record.json) pins `linux/amd64` image `sha256:510c510f300d811df22c7769633575a94939073b529a73125bf96cfb96dc7248`, GCC 16.2.0 and GNU Binutils 2.44. The artifact manifest is [oracle-manifest.json](../../oracle/gcc/16.2.0/oracle-manifest.json), SHA-256 `c9e21c5a6422c65572ee4c4de5578107b82ae92b6730536c4fc76490fe2ecad9`.

The historical model is 7,634,939 bytes, SHA-256 `0c6814473ef9e05d5b9f77c3fea837bc16e0812c4bb0c2e273bd5d695736f379`. Its binding identifies a 136,177-byte full-mode exporter, SHA-256 `854b7635c28dcb226e0fbe24b879c2f377c6b682496131254a985270dfc4fd29`, and receipt-lineage digest `d74f6e5c58a94c3f36ad3c29f03cd00d41493412086cee3b40db4d1c03dc58c5`. The binding and qualification identify this capture, but the inspected inventory does not authenticate a source commit/tree or host resource envelope for that exporter. The separate selected-function model digest `0c8f89f9346782f4bcc9ee4d421200aa7ba29122ce762eb4b267b64b0496d1c1` belongs to a different capture.

The machine component is a separate capture from producer commit `98597c5f1c2c5865d75a1338761af1715bc8ce77`, tree `7dc2316e9f0d8d4a014feed10e4a0892c3ec7af5`. Its request binds the rich ELF (SHA-256 `8009c7cfc4f66017aa932d86a6d4ec7f374e6ab7a01b3ef5ab3d2fcc78c2378b`), canonical function oracle (12,558,460 bytes, SHA-256 `b49b8a72a96580bd8727d9dc530753f40f78185a656f472ebe83a7a1f6fc9aae`) and manifest (SHA-256 `c9e21c5a6422c65572ee4c4de5578107b82ae92b6730536c4fc76490fe2ecad9`). The capture evidence records the bundled decoder, bridge, bundle manifest and producer JAR digest. The compressed report decodes to 19,116,784 bytes, SHA-256 `d9afc3bbdfff322e5d1112d77a7dce23c033d05642ff1cb03e934660a7a3110e`. The JAR digest records a build observation. Source-to-binary attestation, exact producer JVM and peak memory remain unverified. The evidence manifest and component verifier bind the retained request, report, source blobs and producer Git tree. This evidence reproduces positive witnesses but cannot establish completeness. The optional external component is a separate producer and does not support internal call-pair labels. See [#2131](https://github.com/minsago-elite/decomp_thing/issues/2131) and the [inventory's capture identities](../../benchmarks/call-pairs/replay/README.md).

Use Linux x86-64, GNU `readelf`, Python 3.12+ and `pyelftools==0.33`. Run from the repository root with the machine producer commit present locally. Each replay writes to a fresh directory under ignored `build/`. Compare the measurement digest, which remains stable when local Git-object availability differs. The complete report digest may differ because it records availability.

```sh
set -eu
export LC_ALL=C
mkdir -p build/tmp build/cache
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1 GH_PAGER=cat PAGER=cat

python3 -B benchmarks/call-pairs/replay/verify_inventory.py
python3 -B scripts/verify-machine-call-component-evidence.py \
  oracle/gcc/16.2.0/machine-call-component-v1/evidence.json

run_one() {
  out=$(mktemp -d build/call-pair-audit.XXXXXX)
  python3 -B oracle/gcc/call_pair_development.py \
    --output "$out/report.json" > "$out/summary.txt"
  grep '^measurementSha256 ' "$out/summary.txt"
}
run_one
run_one
```

The expected measurement digest is `c3af1aeff305184188201c64af3561f23332e02caac3dc011b53a1251865e772`. Inventory and machine checks reported their retained commitments and 15,376 sites, of which 11,174 are positive internal sites and 4,202 unresolved. Historical v2 reproduced 8,905 recovered pairs (5,536 matched, 1,358 unknown, zero classified as fabricated, 2,011 excluded), 6,894 eligible, no missed known positives, and ten tail-marked reference pairs. These counts apply only to the historical v2 populations.

### Independently counted DWARF fields

Both readers below count only `DW_TAG_call_site` and `DW_TAG_GNU_call_site` debugging information entries (DIEs). Both count 18 true tail flags. The Python and GNU readers are separate implementations.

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
import json, re, subprocess
path = "oracle/gcc/16.2.0/artifacts/gcc-driver.full"
text = subprocess.check_output(["readelf", "--debug-dump=info", path], text=True)
# Parse each DIE header and count only attributes before the next DIE.
rows = []
current = None
for line in text.splitlines():
    if "Abbrev Number:" in line:
        current = None
        if line.rstrip().endswith(("(DW_TAG_call_site)", "(DW_TAG_GNU_call_site)")):
            current = []
            rows.append(current)
        continue
    if current is not None:
        attr = re.match(r"^\s*<[0-9a-f]+>\s+DW_AT_(\w+)\s*:\s*(.*)$", line)
        if attr:
            current.append(attr.groups())
tail_names = {"call_tail_call", "GNU_tail_call"}
print("sites=%d return_pc=%d call_pc=%d true_tail=%d" % (
    len(rows), sum(any(k == "call_return_pc" for k, _ in row) for row in rows),
    sum(any(k == "call_pc" for k, _ in row) for row in rows),
    sum(any(k in tail_names and value.strip() in {"1", "true"}
            for k, value in row) for row in rows)))
with open("oracle/gcc/16.2.0/stripped-recovered-program-model.json") as stream:
    model = json.load(stream)
claims = [c for f in model["functions"] for c in f["calls"]]
assert len(claims) == 8905 and all(isinstance(c, str) for c in claims)
print(len(claims), "string-valued claims")
PY
```

The retained-file count is 15,591 call-site DIEs, all with `DW_AT_call_return_pc`, none with `DW_AT_call_pc`, and 18 true tail flags. A return coordinate is not an instruction coordinate. The historical model contains 8,905 call entries stored as strings without site coordinates or transfer kinds. The records cannot establish a one-to-one association with the machine component’s 15,376 sites.

## 2. Source audit and evidence limits

The pinned files preserve both twins, the manifest, the canonical function oracle, the historical model, binding, qualification and score, and the machine request, evidence and report. The [machine evidence manifest](../../oracle/gcc/16.2.0/machine-call-component-v1/evidence.json) identifies five producer source blobs by path, size and SHA-256. Read the originals from the pinned producer commit in section 1. Four differ from the files at the same paths in the study snapshot. The twins retain symbol, range and unwind metadata. The machine report has positive sites, unresolved sites, caller roots, extents, coordinates, fall-throughs and target identities. Byte and metadata observations from these records leave exhaustive ownership and all-calls completeness unproved.

The rich image retains `.debug_rnglists` and `.debug_aranges`. Both images retain `.eh_frame`. Check section headers, symbols, relocations and frame records with GNU `readelf -W -S -s -r --debug-dump=frames` on each pinned ELF. Count `FUNC` rows separately per symbol table.

The published cross-check in [#2145 comment 7891821817](https://github.com/minsago-elite/decomp_thing/issues/2145#issuecomment-7891821817) reports that the rich ELF `.symtab` has 3,920 `FUNC` entries. Of 149 size-zero entries, 143 are undefined (`UND`) and six are defined in sections. There are 3,419 frame-description entries. Both twins retain eight `.rela.dyn` and 149 `.rela.plt` records. None of their starting offsets fell in executable load segments in the pyelftools check, and neither has `.rela.text`. This does not identify instruction boundaries or establish per-observation byte stability. The 98 paths enumerated by `git ls-tree -r --name-only b9a64e8336236a4456f777a8b3e0f7ca9e4ef22d -- oracle/gcc/16.2.0/` had no standalone `.s`, `.o`, `.map` or `.lst` files, including gzip variants. This filename search does not rule out other records or material outside inspected sources. The assembly fixture covers driver behavior only. No historical case was selected, reviewed or classified.

The audited records supply no authenticated listing, object file or link map tying individual call sites to this exact link. Compiler-derived symbol, unwind and range records can share omissions. The historical pair lists cannot show repeated reference sites. The machine report preserves repeated witness sites, but the machine producer and recovery share the Ghidra decoder. A new build can change layout and ownership. If independent same-link evidence becomes available, stop and reassess the affected evidence rules in a versioned decision before sampling. Keep the machine evidence flags `negativeCompleteness=false` and `complete=false`.

## 3. Scoped observations and eligibility

Define each domain from the exact image digest and independently supported caller ranges, before examining tested recovery, Ghidra output or typed call-site records. Keep range lists and their digest explicit. Two domains differing by one range are different domains. For example, `D1={ [0x1000,0x1100) }` and `D2={ [0x1000,0x1100), [0x1200,0x1210) }` cannot share an absence claim. An embedded pattern cannot establish an instruction boundary. If `e8 01 00 00 00` occurs at offset `0x1042` inside an instruction beginning at `0x1040`, withhold the affirmative observation. Unresolved potential encodings or unknown ownership defeat a scoped absence claim.

Affirmative call-candidate observations and other-transfer observations may co-occur at distinct sites. For example, a call at `0x1040` and a direct jump to the same target at `0x1080` are both retained in the same domain. A no-candidate observation cannot co-occur with a confirmed call candidate for the same complete domain and exact target. For affirmative concordance, require concordant range hints and independent non-Ghidra boundary checks. Both reviewers must identify the same whole instruction at the same offset and independently replay its exact destination from stable bytes. For scoped no-candidate concordance, both must cite the same range digest and reproduce a complete search of all supported encoding windows in that domain. This result alone proves no global absence. Keep each question separate and abstain where evidence is incomplete or conflicting.

**Positive evidence under cpe-v1.** Require a typed DWARF site under its emitting subprogram and strict linkage to the exact emitted callee. Verify the whole ordinary direct call, its unique owner and encoded destination in stable final bytes independently of recovery. A caller with incomplete coverage can still supply this site. A return PC alone needs independent oracle records explicitly pairing the instruction and return coordinates one-to-one in both directions. Neither fixed subtraction nor equal endpoints supply that bridge.

**Primary negative evidence under cpe-v1.** Independently establish exhaustive ownership of every same-link fragment, compiler all-calls completeness with every relevant record accounted for, and stable bytes with no possible direct-call encoding to the target across that scope. Relaxed absence drops only compiler completeness. Both fail on unproved exhaustive ownership.

An unsubmitted response is missing. A submitted refusal to decide is an abstention. Preserve both original forms and cross-tabulate missing, abstaining, discordant and unsupported outcomes. No tie-breaking vote or extrapolation to unreviewed pairs is permitted.

## 4. Proposed diagnostic frame and execution limits

The settled decision in [#2123 comment 7891697223](https://github.com/minsago-elite/decomp_thing/issues/2123#issuecomment-7891697223) specifies a frame of 8,936 directed keys, sorted by `(caller RVA, callee RVA)`. Each key gets one 16-byte unsigned big-endian OS-random priority in a single witnessed post-registration draw. Retain the tape under access controls and commit its digest before selection. Collisions stop the draw, with no redraw, replacement or outcome-dependent stopping. The design does not authorize a draw.

The five main groups and the separate exclusion audit use the first endpoint's root flags, in the order `neither / ownership only / traversal only / both / no root`.

| Allocation stratum | Root-flag counts | Population | Allocation |
| --- | ---: | ---: | ---: |
| Machine outside recovery | (4, 0, 27, 0, 0) | 31 | 31 (census) |
| Machine with historic unknown | (724, 0, 353, 0, 0) | 1,077 | 1,077 (census) |
| Witnessed known | (4548, 0, 761, 0, 0) | 5,309 | 128 at `min(N,64)` per caller-flag cell |
| Unwitnessed known | (0, 0, 227, 0, 0) | 227 | 64 at `min(N,64)` per caller-flag cell |
| Unwitnessed unknown | (36, 1, 244, 0, 0) | 281 | 101 at `min(N,64)` per caller-flag cell |
| Separate excluded | (1498, 1, 506, 0, 6) | 2,011 | 77 across 13 occupied reason-combination × caller-flag strata at `min(N,8)` per cell |

The first five populations total 6,925, and the separate excluded population is 2,011, giving 8,936 = 6,925 + 2,011. The first two allocations cover all 1,108 machine witnesses outside known positives. The remaining main allocations total 293, so the main selected total is 1,401. The separate excluded allocation adds 77, for 1,478 selected keys. Keep empty cells visible alongside the 13 occupied exclusion cells. Rates in empty cells are undefined. The main and diagnostic forms total 2,956. The stipulated first witnessed tape is 142,976 bytes. Keep rootless exclusions visible. In each cell of size `N`, take the `n` lowest priorities. Retain each inclusion probability `n/N`, weight `N/n`, repeated-caller count and failed attempt. Empty cells have no weights.

In each of the four partially sampled main cells, count original agreement, substantive conflict, explicit abstention, corroborated call candidate, corroborated scoped no-candidate and corroborated other transfer separately. Use exact inclusive hypergeometric tails with a simultaneous 95% coverage target for all 24 indicator-by-cell counts. Retain each integer population count for which both one-sided tail probabilities reach at least `1/960`. Take the outer limits across all feasible completions of missing responses. Census cells retain completion uncertainty. Operational missingness and exclusions are descriptive. Withhold population estimates and intervals unless fixed, selection-independent responses are defensible.

**Hypothetical arithmetic control.** Of 64 pairs selected from a cell of 4,548, 58 have the event, two do not and four have unavailable pair-level indicator outcomes. The completed event count can range from 58 through 62. Two missing reviewer forms for the same pair can leave just one indicator outcome unavailable. For each possible completion, invert both inclusive tails at `0.05/(2 × 24) = 1/960`. The [five intervals](https://github.com/minsago-elite/decomp_thing/issues/2145#issuecomment-7891941451) give an outer range of 3,390–4,544. No corpus observations enter this calculation.

## 5. Review boundary and controls

The project owns the decision. The custodian controls access and maintains a restricted crosswalk. Reviewers classify independently and a separate auditor replays their citations. Apply [the inventory handling rules](../../benchmarks/call-pairs/replay/README.md). Permission to share restricted material remains unresolved. Before registration, verify the merged frame, freeze the code, packet limits, reviewer identities, procedure and custody, and verify permissions. Default agent sessions do not demonstrate isolation.

If model reviewers are used, require two different model families and disclose their versions, prior exposure and shared packet builder. Describe the work as model review with no claim of human or external independence. Sessions receive one fresh packet without repository, tools, network, memory, labels, paths, crosswalk or other opinions. Retain request/response hashes and restricted custody logs. Test structural leakage by permuting hidden labels. Six unseen balanced controls and six masked sentinels per reviewer check the review procedure. They cannot estimate reviewer error rates. Stop before selection if source evidence, frame, isolation, authority, capacity, qualification or controls fail. An unblinded mechanical census cannot satisfy blinded agreement or adjudication criteria and cannot promote labels or metrics.

| Authored control | Required disposition |
| --- | --- |
| One form covers D1 and the other D2 | Preserve the domain disagreement and withhold scoped absence. |
| A potential encoding at `0x1042` lies inside a longer instruction | Reject the affirmative observation. An unresolved encoding still blocks a no-candidate finding. |
| A direct call at `0x1040` and a jump at `0x1080` have the same target | Retain both supported observations. |
| One form declines to decide and the other never arrives | Record one explicit abstention and one missing form. Keep the key in the denominator. |
| Both endpoints are valid but the typed association and seals are missing | Withhold historical cpe-v1 eligibility. |
| Reviewers assert a call and no candidate for the same domain and target | Keep both responses, report conflict and leave the result unresolved. |

This source audit addresses criterion 10 of #2123. [#2146](https://github.com/minsago-elite/decomp_thing/issues/2146) checks sampling arithmetic and [#2147](https://github.com/minsago-elite/decomp_thing/issues/2147) exercises authored positives and negatives for criterion 11. [#2148](https://github.com/minsago-elite/decomp_thing/issues/2148) verifies the frame and qualifies the procedure before registration. Criteria 7–9 and 12–14 require actual evidence and review accounting under [#2149](https://github.com/minsago-elite/decomp_thing/issues/2149). No live selection, packet preparation or review took place here.

The audit changes no historical scorer, capture, authenticated oracle boundary, production gate or bundled isolated Ghidra worker design. Production analysis uses bundled Ghidra Java APIs, without requiring `GHIDRA_HOME` or external `analyzeHeadless`. No binaries, derived records, crosswalks, private paths, response material or holdout information are published.
