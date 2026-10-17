class ScanUnavailableError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("scan_unavailable")


class RegistryError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("registry_unavailable_or_invalid_bundle")


class ScanOverloadedError(ScanUnavailableError):
    def __init__(self) -> None:
        RuntimeError.__init__(self, "scan_overloaded")


class ScanTimeoutError(ScanUnavailableError):
    def __init__(self) -> None:
        RuntimeError.__init__(self, "scan_timeout")


class ScanContractError(ScanUnavailableError):
    def __init__(self) -> None:
        RuntimeError.__init__(self, "scan_contract_error")
