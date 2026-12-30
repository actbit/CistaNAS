"""Disposable hosted-CI loopback only: preserve S3 wire requests and deny an exact PUT."""
import argparse
import hashlib
import http.client
import http.server
import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY = 64 * 1024 * 1024
HOP = {"connection", "proxy-connection", "keep-alive", "expect"}

parser = argparse.ArgumentParser()
parser.add_argument("--upstream-port", type=int, required=True)
parser.add_argument("--control", type=Path, required=True)
parser.add_argument("--trace", type=Path, required=True)
parser.add_argument("--ready", type=Path, required=True)
args = parser.parse_args()
assert os.environ.get("GITHUB_ACTIONS") == "true"
assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
assert 1024 < args.upstream_port < 65536
root = Path(os.environ["RUNNER_TEMP"]).resolve()
for p in [args.control, args.trace, args.ready]:
    assert p.resolve().is_relative_to(root)


class Relay(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        # No request paths, authorization headers, bodies or credentials.
        pass

    def raw_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            parts, size = [], 0
            while True:
                header = self.rfile.readline(8193)
                if not header.endswith(b"\r\n") or len(header) > 8192:
                    raise ValueError("chunk header")
                length = int(header.split(b";", 1)[0], 16)
                if length < 0 or size + length > MAX_BODY:
                    raise ValueError("body bound")
                parts.append(header)
                size += len(header)
                if not length:
                    while True:
                        trailer = self.rfile.readline(8193)
                        if not trailer.endswith(b"\r\n") or len(trailer) > 8192:
                            raise ValueError("trailer")
                        parts.append(trailer)
                        size += len(trailer)
                        if size > MAX_BODY:
                            raise ValueError("trailer bound")
                        if trailer == b"\r\n":
                            return b"".join(parts)
                body = self.rfile.read(length + 2)
                if len(body) != length + 2 or not body.endswith(b"\r\n"):
                    raise ValueError("short body")
                parts.append(body)
                size += len(body)
                if size > MAX_BODY:
                    raise ValueError("body bound")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= MAX_BODY:
            raise ValueError("body bound")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("short body")
        return body

    def relay(self):
        if not self.path.startswith("/") or self.path.startswith("//"):
            self.send_error(400)
            return
        conn = None
        try:
            body = self.raw_body()
            try:
                control = json.loads(args.control.read_text())
            except FileNotFoundError:
                control = None
            # Fault only the exact scoped ciphertext PUT selected by the test.
            if self.command == "PUT" and control and "status" in control and urlsplit(self.path).path == control["path"]:
                status = control["status"]
                if status not in (403, 503):
                    raise ValueError("fault status")
                code = "AccessDenied" if status == 403 else "ServiceUnavailable"
                record = {"status": status, "pathSha": hashlib.sha256(control["path"].encode()).hexdigest().upper()}
                with args.trace.open("a") as trace:
                    trace.write(json.dumps(record) + "\n")
                xml = f"<Error><Code>{code}</Code><Message>isolated fixture fault</Message></Error>".encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(xml)))
                self.end_headers()
                self.wfile.write(xml)
                return

            conn = http.client.HTTPConnection("127.0.0.1", args.upstream_port, timeout=60)
            conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            # Preserve the original signed Host, exact target and AWS headers.
            # A chunked request is passed verbatim including its wire framing.
            for name, value in self.headers.items():
                if name.lower() not in HOP:
                    conn.putheader(name, value)
            conn.endheaders(body)
            reply = conn.getresponse()
            payload = reply.read(MAX_BODY + 1)
            if len(payload) > MAX_BODY:
                raise ValueError("response bound")
            # Relay the genuine store response only after a bounded delay.
            # The test sets a real client deadline after seeing this marker.
            # The PUT may already be committed by S3, even if its response is
            # lost; exact replay must reconcile the immutable bytes.
            if control and control.get("delay") == 8 and self.command == control.get("method") and urlsplit(self.path).path == control["path"]:
                record = {"event": "upstream_complete", "method": self.command, "status": reply.status,
                          "pathSha": hashlib.sha256(control["path"].encode()).hexdigest().upper()}
                with args.trace.open("a") as trace:
                    trace.write(json.dumps(record) + "\n")
                time.sleep(8)
                record["event"] = "delay_elapsed"
                with args.trace.open("a") as trace:
                    trace.write(json.dumps(record) + "\n")
            self.send_response(reply.status, reply.reason)
            for name, value in reply.getheaders():
                if name.lower() not in HOP | {"content-length", "transfer-encoding", "server", "date"}:
                    self.send_header(name, value)
            length = reply.getheader("Content-Length", "0") if self.command == "HEAD" else str(len(payload))
            self.send_header("Content-Length", length)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            self.close_connection = True
            # A generic error without logging a request or its contents.
            try:
                self.send_error(502)
            except OSError:
                pass
        finally:
            if conn:
                conn.close()

    do_GET = do_HEAD = do_PUT = do_DELETE = do_POST = relay


with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay) as server:
    args.ready.write_text(str(server.server_address[1]))
    server.serve_forever()
