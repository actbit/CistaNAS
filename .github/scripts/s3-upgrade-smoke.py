"""Synthetic byte roundtrip against a disposable local CI app."""
from contextlib import closing
import hashlib
import http.client
import json
import os
import sys
import time

VOLUME = "upgradegate"
PASSWORD = os.environ["ADMIN_PASSWORD"]
LOGIN = {"username": "admin", "password": PASSWORD}
FIXTURES = {
    "small.bin": hashlib.shake_256(b"s3-upgrade-small-v1").digest(131073),
    "cross-boundary.bin": hashlib.shake_256(b"s3-upgrade-boundary-v1").digest(4194341),
}


def request(method, path, statuses, data=None, headers=None):
    headers = {"Host": "localhost", **(headers or {})}
    if isinstance(data, dict):
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    with closing(http.client.HTTPConnection("127.0.0.1", 8080, timeout=45)) as conn:
        conn.request(method, path, data, headers)
        reply = conn.getresponse()
        body = reply.read()
        if reply.status not in statuses:
            raise ValueError((method, path, reply.status, body[:250]))
        return body, dict((k.lower(), v) for k, v in reply.getheaders())


def wait_for_health():
    for attempt in range(60):
        try:
            request("GET", "/health", (200,))
            return
        except (OSError, http.client.HTTPException, ValueError):
            if attempt == 59:
                raise
            time.sleep(2)


phase = sys.argv[1]
assert phase in ("seed", "verify")
wait_for_health()
if phase == "seed":
    result, _ = request("GET", "/api/v1/auth/has-users", (200,))
    if not json.loads(result)["hasUsers"]:
        request("POST", "/api/v1/auth/setup", (200,), LOGIN)
token, _ = request("POST", "/api/v1/auth/login", (200,), LOGIN)
auth = {"Authorization": "Bearer " + json.loads(token)["accessToken"]}
volume = dict(LOGIN, name=VOLUME)
if phase == "seed":
    request("POST", "/api/v1/volumes", (201,), dict(volume, encrypted=True), auth)
    for name, body in FIXTURES.items():
        request("PUT", f"/api/v1/files/{VOLUME}/{name}", (200,), body,
                dict(auth, **{"Content-Type": "application/octet-stream", "If-None-Match": "*"}))
else:
    request("POST", f"/api/v1/volumes/{VOLUME}/mount", (200,), volume, auth)
for name, expected in FIXTURES.items():
    actual, headers = request("GET", f"/api/v1/files/{VOLUME}/{name}", (200,), headers=auth)
    digest = hashlib.sha256(actual).hexdigest()
    assert len(actual) == int(headers["content-length"]) == len(expected), name
    assert digest == hashlib.sha256(expected).hexdigest(), name
    print(phase, name, len(actual), digest)
