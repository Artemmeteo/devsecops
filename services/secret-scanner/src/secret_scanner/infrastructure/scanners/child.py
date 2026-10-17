import os
import resource
import sys


def main() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16_777_216, 16_777_216))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    os.execve(sys.argv[1], sys.argv[1:], dict(os.environ))  # noqa: S606 - trusted wrapper argv


if __name__ == "__main__":
    main()
