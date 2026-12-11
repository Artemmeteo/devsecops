import base64
import json
import sys
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from agenticsec.project_inputs.archive import open_tar_gz
from agenticsec.project_inputs.limits import SnapshotUploadLimits


def main() -> None:
    data = sys.stdin.buffer.read()
    with (
        TemporaryDirectory() as staging,
        open_tar_gz(
            BytesIO(data),
            expected_sha256=sha256(data).hexdigest(),
            limits=SnapshotUploadLimits(),
            staging_dir=Path(staging),
        ) as files,
    ):
        contents = {path: base64.b64encode(stream.read()).decode("ascii") for path, stream in files}
    print(json.dumps(contents, ensure_ascii=False))


if __name__ == "__main__":
    main()
