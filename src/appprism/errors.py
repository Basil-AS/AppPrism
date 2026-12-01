"""Domain exceptions for importing untrusted artifacts."""


class ArtifactImportError(ValueError):
    """The selected file is malformed, unsafe, or an unsupported container."""
