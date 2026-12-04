import os
import stat
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import BinaryIO


class InputLimitError(ValueError):
    """The selected inputs exceed their combined size budget."""


@contextmanager
def open_regular_file(root: Path, relative: Path) -> Generator[BinaryIO]:
    if relative.is_absolute() or ".." in relative.parts or not relative.name:
        raise ValueError("invalid_file_input")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as descriptors:
        directory = os.open(root, directory_flags)
        descriptors.callback(os.close, directory)
        for component in relative.parts[:-1]:
            directory = os.open(component, directory_flags, dir_fd=directory)
            descriptors.callback(os.close, directory)
        descriptor = os.open(
            relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("invalid_file_input")
            yield stream


def read_bounded_file(root: Path, relative: Path, limit: int) -> bytes:
    with open_regular_file(root, relative) as stream:
        if len(contents := stream.read(limit + 1)) > limit:
            raise InputLimitError
    return contents
