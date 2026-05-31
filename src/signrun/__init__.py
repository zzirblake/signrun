"""signrun -- signed integrity records for scientific Python pipelines.

DSSE-enveloped in-toto Statement v1 signed with Ed25519. Captures declared
inputs, code, traced imports, declared outputs, runtime, and git state. See
`docs/threat-model.md` for what signrun does and does not protect against.
"""

__version__ = "0.1.0"
__predicate_type__ = "https://corman.io/signrun/Provenance/v0.1"
