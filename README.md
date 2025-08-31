# kindred-provenance
CLI to stamp and verify artifacts with C2PA-style manifests + Kindred UID.

## Install
pipx install .

## Usage
phi-stamp file.png --role Weaver -V FIELD-COH --sidecar same --root /path/to/workspace
phi-verify file.png --root /path/to/workspace
