# Frozen comparison plan for the authored controls

The [approved test plan](https://github.com/minsago-elite/decomp_thing/issues/2158#issuecomment-7896167532)
uses the published #2136 controls at `dfdde19c95351c97f759b31a4c28ffed471c2dd7`.
It fixes the original 594-file, 3,258,146-byte corpus of observations. The
69,606-byte canonical inventory has SHA-256
`d7849ea1f083fa5e73b9965e50a31541cd0773c4282b06427aef8cbb658eb941`.
An incomplete or changed original stops its comparison. The original equality
control and three strict failures stand.

For each of the four registered settings, use the original two C files, locked
driver, GNU assembler and BFD, flags, guest working directory, file names,
separate translation units and link order. The base commands come from the
[published recipe](../../../../oracle/call_pairs/compiler_controls/capture.py).

- T adds `-save-temps=obj` to each compile.
- L adds `-Wa,-al=<stem>.lst` to each compile.
- M replaces `-Wl,-v` with `-Wl,-v,-Map,link.map` at link.
- Link off, T, L, M, TL, TM, LM and TLM once per setting. Off omits all
  three. Keep every attempt in its own workspace. Repeat TLM once per
  setting in a fresh, separately verified root.
- Keep the original strip and two execution checks. Run all guest steps
  offline in the published sandbox after checking the receipt and full root
  immediately before dispatch. Keep the original 16 MiB file limit, 30
  CPU seconds per process and 45 seconds per dispatch.
- This implementation measures only the eight diagnostics and the fresh
  TLM repeat, for 36 planned links. The plan allows at most one documented
  infrastructure retry before any compilation output. This runner makes no
  automatic retry. Retain missing, failed and withheld outcomes.

Compare every complete image against the corresponding genuine off image.
Require literal mapped equality, including the ELF header and build ID,
identical mapping, permissions, zero fill and relocation effects. Check
rich/stripped semantics separately. Header-normalized and descriptor-masked
comparisons are diagnostics. Verify complete same-link evidence, independent
clean reproduction and typed call associations where the setting calls for
them. An unavailable required step stops a passing conclusion. Replay the
complete inventory and comparisons offline twice. If no measured procedure
qualifies, report the stopping differences and bound the result to this plan.
