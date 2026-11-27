"""Exercise both TLS binaries and a normal server shutdown in sanitizer CI."""

import argparse
import json
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def wait_for_server(server, port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError(f"server exited before accepting connections: {server.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start within 10 seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    args = parser.parse_args()
    build_dir = args.build_dir.resolve()

    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        cert = work / "server.crt"
        key = work / "server.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]

        with (work / "server.out").open("w+") as server_output:
            server = subprocess.Popen(
                [str(build_dir / "server"), "--cert", str(cert), "--key", str(key),
                 "--port", str(port), "--threads", "4", "--log-file",
                 str(work / "server.log")],
                stdout=server_output, stderr=subprocess.STDOUT,
            )
            try:
                wait_for_server(server, port)
                client = subprocess.run(
                    [str(build_dir / "client"), "--host", "localhost", "--port",
                     str(port), "--clients", "20", "--threads", "4", "--packets",
                     "5", "--cert", str(cert), "--log-file", str(work / "client.log")],
                    capture_output=True, text=True, timeout=30,
                )
                print(client.stdout, end="")
                print(client.stderr, end="")
                if client.returncode != 0:
                    raise RuntimeError(f"client exited with code {client.returncode}")
                if "Completed clients: 20/20; packets received: 100/100" not in client.stdout:
                    raise RuntimeError("client did not complete all packets")

                # Secure defaults must reject the local, untrusted certificate.
                untrusted = subprocess.run(
                    [str(build_dir / "client"), "--host", "localhost", "--port", str(port),
                     "--packets", "1", "--log-file", str(work / "untrusted.log")],
                    capture_output=True, text=True, timeout=30,
                )
                if untrusted.returncode != 1 or "TLS handshake:" not in untrusted.stdout:
                    raise RuntimeError(f"untrusted certificate not rejected: {untrusted.stdout} {untrusted.stderr}")

                for label, options, expected in [
                    ("insecure", ["--insecure", "--packets", "1", "--payload-size", "0"],
                     "Completed clients: 1/1; packets received: 1/1"),
                    ("duration", ["--cert", str(cert), "--duration", "1", "--payload-size", "4096"],
                     "Completed clients: 1/1; packets received:"),
                ]:
                    result = subprocess.run(
                        [str(build_dir / "client"), "--host", "localhost", "--port", str(port),
                         "--log-file", str(work / f"{label}.log"), *options],
                        capture_output=True, text=True, timeout=30,
                    )
                    if result.returncode != 0 or expected not in result.stdout:
                        raise RuntimeError(f"{label} scenario failed: {result.stdout} {result.stderr}")
                    if label == "duration" and "/duration" not in result.stdout:
                        raise RuntimeError("duration mode did not override packet target")
                    if "p99=" not in result.stdout or "MiB/s" not in result.stdout:
                        raise RuntimeError("load metrics missing")

                # JSON report: parse it and check the keys and plausible values.
                report_path = work / "report.json"
                result = subprocess.run(
                    [str(build_dir / "client"), "--host", "localhost", "--port", str(port),
                     "--clients", "4", "--threads", "2", "--packets", "5",
                     "--cert", str(cert), "--json", str(report_path),
                     "--log-file", str(work / "json.log")],
                    capture_output=True, text=True, timeout=30,
                )
                if result.returncode != 0:
                    raise RuntimeError(f"json scenario failed: {result.stdout} {result.stderr}")
                report = json.loads(report_path.read_text())
                if report["host"] != "localhost" or report["port"] != port:
                    raise RuntimeError(f"json report has wrong target: {report}")
                parameters = report["parameters"]
                if (parameters["clients"], parameters["threads"], parameters["packets"]) != (4, 2, 5):
                    raise RuntimeError(f"json report has wrong parameters: {parameters}")
                results = report["results"]
                if results["completed_clients"] != 4 or results["packets_received"] != 20:
                    raise RuntimeError(f"json report has wrong counters: {results}")
                if results["throughput_packets_per_s"] <= 0 or results["throughput_mib_per_s"] <= 0:
                    raise RuntimeError(f"json report has wrong throughput: {results}")
                for section in ("request_latency_us", "setup_latency_us"):
                    latency = results[section]
                    if latency["samples"] <= 0 or not 0 < latency["p50"] <= latency["p99"]:
                        raise RuntimeError(f"json report has wrong {section}: {latency}")

                for binary, options in [
                    ("client", ["--host", "localhost", "--timeout-ms", "0"]),
                    ("client", ["--host", "localhost", "--payload-size", "65536"]),
                    ("client", ["--host", "localhost", "--duration", "1", "--packets", "1"]),
                    ("client", ["--host", "localhost", "--cert", str(cert), "--insecure"]),
                    ("server", ["--cert", str(cert), "--key", str(key), "--max-connections", "0"]),
                    ("server", ["--cert", str(cert), "--key", str(key), "--max-payload", "65536"]),
                ]:
                    invalid = subprocess.run([str(build_dir / binary), *options],
                                             capture_output=True, text=True, timeout=10)
                    if invalid.returncode != 1:
                        raise RuntimeError(f"invalid CLI arguments accepted: {options}: {invalid.stderr}")

                server.send_signal(signal.SIGTERM)
                if server.wait(timeout=10) != 0:
                    raise RuntimeError(f"server exited with code {server.returncode}")
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
                server_output.seek(0)
                print(server_output.read(), end="")


if __name__ == "__main__":
    main()
