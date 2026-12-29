# Golden masters of nodes-control-goservice

A copy of the three states of `golden-masters/` that the idp's pact is made from (`connect.Nodes` and the listener of `DeviceRemoved`).
It is from the release **2026.1228.93200** of nodes-control-goservice (module version `v0.20261228.93200`).

It is a copy because that service belongs to the project `nodes`. A repository of the project `qits` names no module of another project in
its `go.mod`: a new platform has only its own project, and could not build this one (qits-5163). The service checks the released pact
before each of its releases, so an old copy hides no break.

To refresh it, do not edit the files by hand:

    cd "$(mktemp -d)" && go mod init copy
    go mod download -json qits.wohlben.eu/nodes-control-golden-masters@<version>   # says "Dir"
    python3 copy.py <Dir>/golden-masters                                           # in this folder

Then write the pact again: `QITS_GOLDEN_UPDATE=true go test ./internal/contracts -run TestOwnPacts`.
