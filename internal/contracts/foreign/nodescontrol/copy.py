#!/usr/bin/env python3
"""copy.py <golden-masters folder of nodes-control-goservice>: writes the copy beside this file."""
import json
import pathlib
import shutil
import sys

STATES = {
    "a device of a person, asked by a service",
    "an entrance for devices, asked by a service",
    "an entrance for devices, asked by the person",  # the only one that has the entrance read; everybody gets the same answer
}

source, target = pathlib.Path(sys.argv[1]), pathlib.Path(__file__).parent / "golden-masters"
index = json.loads((source / "index.json").read_text())
index["states"] = [s for s in index["states"] if s["name"] in STATES]
assert len(index["states"]) == len(STATES), "a state is not there"
shutil.rmtree(target, ignore_errors=True)
for state in index["states"]:
    shutil.copytree(source / state["slug"], target / state["slug"], copy_function=shutil.copyfile)
(target / "index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n")
