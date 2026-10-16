"""Only fixed messages cross application boundaries; never attach upstream text."""


class ScanUnavailableError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("scan_unavailable")


class RegistryError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("registry_unavailable_or_invalid_bundle")
