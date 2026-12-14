"""Run the standalone Twinr bindings and Leyline against the same local HTTP/2 server."""

import json
import os
import sys
import tempfile
from pathlib import Path

import run


def main(output):
    names = ["twinr", "leyline", "twinr-python", "twinr-node"]
    run.CLIENTS["leyline"] = {
        "engine": "all", "cmd": [run.ROOT / "target/release/leyline-bench"],
    }
    run.SCENARIOS = run.SCENARIOS[:2]
    os.environ["BENCH_API"] = "1"
    with tempfile.TemporaryDirectory() as workdir:
        server = run.Server(Path(workdir))
        try:
            samples = run.throughput(server, names, 5, 1, 3)
            result = {
                "body_bytes": int(server.body), "client_cpus": run.CLIENT_CPUS,
                "server_cpus": run.SERVER_CPUS, "throughput": samples,
            }
            output.write_text(json.dumps(result, indent=2) + "\n")
            result["idle"] = run.idle(server, names, 5)
            output.write_text(json.dumps(result, indent=2) + "\n")
        finally:
            server.proc.kill()
            server.proc.wait()


if __name__ == "__main__":
    main(Path(sys.argv[1]))
