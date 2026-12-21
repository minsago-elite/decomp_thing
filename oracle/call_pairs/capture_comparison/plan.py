"""Frozen linked diagnostics against the published capture-off controls."""

from pathlib import Path

from oracle.call_pairs.compiler_controls.capture import recipe as original_recipe

VARIANTS = ("off", "T", "L", "M", "TL", "TM", "LM", "TLM", "TLM-repeat")


def recipe(control, pin, expected, driver, optimization, variant):
    if variant not in VARIANTS:
        raise ValueError(f"unregistered capture variant: {variant}")
    steps = original_recipe(control, pin, expected, driver, optimization, "capture-off")
    features = "TLM" if variant == "TLM-repeat" else variant
    result = []
    for stage, args, inputs, outputs in steps:
        if stage.startswith("compile-"):
            stem = Path(inputs[0]).stem
            index = args.index("-c")
            flags = []
            if "T" in features:
                flags.append("-save-temps=obj")
                outputs += [f"{stem}.s", f"{stem}.i"]
            if "L" in features:
                flags.append(f"-Wa,-al={stem}.lst")
                outputs += [f"{stem}.lst"]
            args[index:index] = flags
        elif stage == "link" and "M" in features:
            args[args.index("-Wl,-v")] = "-Wl,-v,-Map,link.map"
            outputs += ["link.map"]
        result.append((stage, args, inputs, outputs))
    return result
