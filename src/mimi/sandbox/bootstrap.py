"""Sandbox bootstrap process. Imports all helpers before applying Landlock."""

from __future__ import annotations

import base64
import json
import os
import resource
import sys

from mimi.sandbox.landlock import apply_landlock
from mimi.sandbox.seccomp import apply_seccomp


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(125)
    try:
        config = json.loads(base64.urlsafe_b64decode(sys.argv[1].encode("ascii")))
        limits = config["limits"]
        resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_seconds"], limits["cpu_seconds"]))
        resource.setrlimit(resource.RLIMIT_AS, (limits["memory_bytes"], limits["memory_bytes"]))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits["file_bytes"], limits["file_bytes"]))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        executable = config["executable"]
        apply_landlock(config["readonly_roots"], config["writable_roots"],
                       require_network_denial=True, executable_paths=config["executable_paths"])
        apply_seccomp()
        os.execve(executable, config["argv"], config["environment"])
    except BaseException as exc:
        message = f"MIMI_SANDBOX_BOOTSTRAP_FAILURE: {type(exc).__name__}: {exc}\n"
        os.write(2, message.encode("utf-8", "replace")[:2048])
        raise SystemExit(125) from None


if __name__ == "__main__":
    main()
