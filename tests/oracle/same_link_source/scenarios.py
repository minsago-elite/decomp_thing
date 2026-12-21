"""Mutations adapted from the authored scenarios in candidate A (4e6473498cc3)."""

from . import elfbuild as B

SCENARIOS = {
    "base": {},
    "swapped-targets": {"sites": [{"ret": 0x105, "origin": "C"}, {"ret": 0x10A, "origin": "B"}]},
    "conflict-instruction": {"sites": [{"pc": 0x100, "ret": 0x105, "origin": "B"},
                                       {"pc": 0x101, "ret": 0x105, "origin": "B"}, {"ret": 0x10A, "origin": "C"}]},
    "conflict-return": {"sites": [{"pc": 0x100, "ret": 0x105, "origin": "B"},
                                  {"pc": 0x100, "ret": 0x106, "origin": "B"}, {"ret": 0x10A, "origin": "C"}]},
    "ambiguous-return": {"sites": [{"ret": 0x105, "origin": "B"}, {"ret": 0x105, "origin": "B"},
                                   {"ret": 0x10A, "origin": "C"}]},
    "ambiguous-both": {"sites": [{"pc": 0x100, "ret": 0x10A, "origin": "B"}]},
    "only-second": {"sites": [{"ret": 0x10A, "origin": "C"}]},
    "empty-typed": {"sites": []},
    "lexical-parent": {"sites": [{"ret": 0x105, "origin": "B", "wrap": "lexical"}, {"ret": 0x10A, "origin": "C"}]},
    "tail-call": {"sites": [{"ret": 0x105, "origin": "B", "tail": True}, {"ret": 0x10A, "origin": "C"}]},
    "missing-origin": {"sites": [{"ret": 0x105}, {"ret": 0x10A, "origin": "C"}]},
    "object-write": {"extra_obj_relocs": [(0x84, 2, 0, 0)]},
    "object-write-before": {"extra_obj_relocs": [(0x7C, 2, 0, 0)]},
    "dynamic-write": {"dyn_relocs": [(0x104, 2, 0, 0)]},
    "dynamic-write-shifted": {"dyn_relocs": [(0x105, 2, 0, 0)]},
    "packed-table": {"packed_dyn": True},
    "changed-opcode": {"text_edits": {0x100: b"\xe9"}},
    "addrx-unresolved": {"sites": [{"ret": 9, "ret_form": B.DW["addrx1"], "origin": "C"}],
                         "dwarf_kwargs": {"addr_table": [0x1, 0x2]}},
    "failed-after-second": {"sites": [{"ret": 0x10A, "origin": "C"}], "dwarf_kwargs": {"bad_unit_after": True}},
}

POSSIBLE = {
    "possible-complete": {},
    "possible-gap": {"split_contribution": True},
    "possible-failed": {"failed_possible": True},
}
