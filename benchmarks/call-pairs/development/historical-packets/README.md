# Authored historical call-pair packet controls

The offline demo uses sixteen invented pairs from a hand-written, sparse x86-64 byte image. It exercises the scoped observations in the [historical review decision](../../../../docs/decisions/call-pair-historical-review-v1.md) for [#2147](https://github.com/minsago-elite/decomp_thing/issues/2147). The programs and metadata stipulations are development fixtures. The demo does not execute the bytes. Its scope excludes historical inputs, sampling, actual reviews, and the later qualification and sentinel controls.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12 or newer and GNU Binutils `objdump` (`binutils` on Ubuntu 24.04). The shell driver uses Bash and standard GNU utilities. Python needs only the standard library. `unshare` from util-linux provides network isolation if unprivileged user and network namespaces are enabled. Without that facility the same commands can run offline by omitting `unshare -Urn --`. Use a fresh output directory for each run.

```sh
mkdir -p build/tmp build/cache
export LC_ALL=C TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1 GH_PAGER=cat PAGER=cat

unshare -Urn -- python3 -B -m unittest discover -s tests/oracle -p 'test_call_pair_historical_packets.py' -v

run_root=$(mktemp -d build/historical-packets.XXXXXX)
driver=benchmarks/call-pairs/development/historical-packets/verify-controls.sh
unshare -Urn -- bash "$driver" "$run_root/first" > "$run_root/first.log" 2>&1
unshare -Urn -- bash "$driver" "$run_root/second" > "$run_root/second.log" 2>&1
cmp "$run_root/first.log" "$run_root/second.log"
diff -qr "$run_root/first" "$run_root/second"
```

Each invocation assembles masked forms from [the pinned authored source](source.json), independently verifies the forms and responses, and repeats with hidden records permuted across pair identifiers. The only difference under that permutation is `hidden.json`. It then alters the scope digest, drops a fragment, changes relative target arithmetic, fabricates a withheld form and substitutes a stale decoder identity. Each altered artifact must exit with the expected error. The driver prints and compares canonical file hashes. Exact audit bytes depend on matching tool identities, which the audit records. All outputs are under ignored `build/`.

## Evidence and custody

- `packets.json` holds the synthetic form views. Each has the same three questions and field schema. A reader receives a single form view. Coordinates are relative to the caller, at offset zero, and all ranges are half-open. Site citations carry offset, whole instruction bytes and exact destination. Gap codes describe missing scope or uncertain evidence. The demo leaves symbols, file locations, raw endpoint RVAs, source ledgers, hidden labels, predictions, typed coordinates and the second form outside the view.
- `routing.json` holds the restricted receipt and crosswalk, including both routes for each unavailable case. Authored reviewer-specific test keys yield distinct form identifiers. The published keys test the masking and routing mechanism without any study randomness or real secrecy claim. Shared domain digests identify the image and exact ordered ranges. Different fragment lists produce different digests.
- `hidden.json` holds the stipulated truth and faux tested fields. Packet construction and replay consume the pinned authored source without opening those fields. The permutation reassigns complete hidden rows while holding byte evidence and routes fixed. Packet membership, exact bytes, field structure, crosswalk, audit and scripted concordance all stay identical.
- `audit.json` holds the raw source digest, canonical sparse image identity, separate stipulated layout and ownership ledgers, instruction list, relocation ledger and exact tool identities. The auditor projects the expected fields and checks membership against the original records without invoking the packet builder. GNU objdump independently checks every shown fragment against the manual instruction listing. For supported transfers, a separate signed displacement calculation must reproduce the decoder destination.
- `concordance.json` holds the original scripted responses and question-level counts. These responses test the matcher and make no claim about reviewer independence. The matcher requires identical scope and independently replayed citations for corroboration. Missing forms, express abstentions, disagreements and unsupported assertions remain visible. Withheld forms stay in the denominator.

Both range sources and the byte image have a common fixture author. Their overlapping claims test consistency and their omissions limit scope. The manual instruction list and GNU decoder supply separate boundary checks from the same bytes. A no-candidate observation checks each byte start in each fragment for the supported unprefixed `E8 rel32` windows. The scan records every possible `E8` start, including embedded hits and truncated windows. A prefix-adjacent window is conservatively unsupported. Each search stops at its fragment boundary. Unknown extents, coverage gaps, ambiguous ownership, disagreements and unstable bytes block absence. Whole stable ordinary calls and separate `E9 rel32` or `EB rel8` jumps can yield affirmative observations where their evidence agrees. The scanner models the authored encoding envelope.

| Control | Expected observation |
| --- | --- |
| Repeated ordinary calls with only one hidden return record, representing an omitted inline-origin record | Both whole call sites survive and the separately cited jump co-occurs. |
| Independently supported disjoint fragments | The second fragment supplies the call. A response covering only the first fragment has a different domain digest. |
| Stipulated absence with a call one byte beyond the target | The full scoped window census rules out the exact target. |
| Plausible embedded, prefixed or truncated encoding | The search retains the problematic window and withholds absence. No whole supported call is corroborated. |
| Competing owner, conflicting boundary list, unknown extent or unstable bytes | The affected conclusion is withheld. |
| Return coordinate at the next entry, endpoint-only and withheld inputs | A return address cannot identify a site. Endpoints give no site evidence. Withheld routes replay with no issued packet. |
| Jump-only and backward call | The direct jump and no-candidate observations can co-occur. The backward displacement sign is checked and an opposed same-domain response is preserved. |

All claim wording is scoped to authored bytes and ranges. The independent [evaluation protocol](../../../../docs/decisions/call-pair-evaluation-v1.md) additionally requires exact typed associations and prospective seals for cpe-v1 eligibility. Neither diagnostic evidence nor scripted concordance changes historical v2 or establishes cpe-v1 labels, scores, verdicts or additional positives.
