"""r8gd-medium-bulk-body-of-100-mib-indexed-and-one-byte-more-rejected."""
from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.parse

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

CHECK = "r8gd-medium-bulk-body-of-100-mib-indexed-and-one-byte-more-rejected"
GROUP = "data-plane"
SERVICES = ["opensearch"]

INSTANCE_TYPE = "r8gd.medium.search"
# The documented maximum HTTP request payload for this instance type: 100 MiB.
PAYLOAD_LIMIT = 100 * 1024 * 1024
INDEX = "payload-bound"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gone_when_deleted(osc, name: str, budget_s: float) -> None:
    """Delete the domain, then poll DescribeDomain until it answers not-found."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            osc.describe_domain(DomainName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still listed {budget_s:.0f}s after DeleteDomain")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _endpoint_when_ready(ctx, osc, name: str) -> tuple[str, dict]:
    """Poll DescribeDomain, backing off, until the domain stops processing and has an endpoint."""
    left = ctx.time_left()
    budget = 1500.0 if left is None else max(60.0, min(1500.0, left - 420.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    status: dict = {}
    while True:
        status = osc.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Processing") is False and status.get("Endpoint"):
            return status["Endpoint"], status
        if time.monotonic() > deadline:
            raise AssertionError(
                f"domain {name} published no endpoint in {budget:.0f}s: "
                f"Processing={status.get('Processing')!r} Endpoint={status.get('Endpoint')!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _read_head(sock, buf: bytes) -> tuple[bytes, bytes]:
    """Read from ``sock`` until a blank line ends a response head; return (head, rest)."""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise AssertionError(f"connection closed inside a response head: {buf[:300]!r}")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def _status_of(head: bytes) -> int:
    return int(head.split(b"\r\n", 1)[0].split(b" ")[1])


def _unchunk(data: bytes) -> bytes:
    out = b""
    while data:
        size_line, _, data = data.partition(b"\r\n")
        size = int(size_line.split(b";")[0], 16)
        if size == 0:
            break
        out += data[:size]
        data = data[size + 2:]
    return out


def _send(ctx, endpoint: str, method: str, path: str, body: bytes = b"",
          content_type: str = "application/json") -> tuple[int, bytes]:
    """One SigV4-signed HTTP/1.1 request with Expect: 100-continue; returns (status, body).

    The body goes out only after a 100 Continue (or a short silence), so a refusal the server
    makes from Content-Length alone is read rather than lost to a reset connection.
    """
    base = ctx.endpoint_url(f"https://{endpoint}")
    parts = urllib.parse.urlsplit(base)
    tls = parts.scheme == "https"
    port = parts.port or (443 if tls else 80)
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    headers = {"Content-Type": content_type, "Expect": "100-continue"}
    req = AWSRequest(method=method, url=base.rstrip("/") + path, data=body, headers=headers)
    SigV4Auth(creds, "es", ctx.region).add_auth(req)
    host_header = parts.netloc
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}",
             f"Content-Length: {len(body)}", "Connection: close"]
    lines += [f"{k}: {v}" for k, v in req.headers.items() if k.lower() not in ("host", "content-length")]
    raw = socket.create_connection((parts.hostname, port), timeout=60)
    sock = _ssl_context(ctx.http_verify).wrap_socket(raw, server_hostname=parts.hostname) if tls else raw
    try:
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        buf = b""
        interim = None
        sock.settimeout(5)
        try:
            head, buf = _read_head(sock, b"")
            interim = _status_of(head)
        except socket.timeout:
            interim = None
        sock.settimeout(120)
        if interim is None or interim == 100:
            if body:
                sock.sendall(body)
            head, buf = _read_head(sock, buf)
            while _status_of(head) == 100:
                head, buf = _read_head(sock, buf)
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        sock.close()
    if b"transfer-encoding: chunked" in head.lower():
        buf = _unchunk(buf)
    return _status_of(head), buf


def _json(status: int, data: bytes, what: str) -> dict:
    try:
        return json.loads(data)
    except ValueError as exc:
        raise AssertionError(f"{what} answered HTTP {status} with a non-JSON body {data[:300]!r}") from exc


def _bulk_body(doc_id: str, total: int) -> bytes:
    """A one-document _bulk body of exactly ``total`` bytes, padded with JSON whitespace."""
    action = json.dumps({"index": {"_index": INDEX, "_id": doc_id}}).encode()
    source = json.dumps({"leg": doc_id}).encode() + b"\n"
    pad = total - len(action) - 1 - len(source)
    body = action + b" " * pad + b"\n" + source
    assert len(body) == total, f"built a {len(body)}-byte body, wanted {total}"
    return body


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """On an r8gd.medium.search domain a _bulk body of exactly 100 MiB is indexed, and one byte more
    is refused with HTTP 413 and leaves its document unwritten.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/limits.html
    """
    osc = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-osl-")[:28].rstrip("-").lower()
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "es:ESHttp*",
            "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        }],
    })
    osc.create_domain(
        DomainName=name,
        EngineVersion="OpenSearch_2.19",
        ClusterConfig={"InstanceType": INSTANCE_TYPE, "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": False},
        DomainEndpointOptions={"EnforceHTTPS": True},
        AccessPolicies=policy,
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _gone_when_deleted(osc, n, 1500.0))

    endpoint, status = _endpoint_when_ready(ctx, osc, name)
    got_type = status["ClusterConfig"]["InstanceType"]
    assert got_type == INSTANCE_TYPE, f"domain runs {got_type!r}, expected {INSTANCE_TYPE!r}"

    # A new domain's access policy can take a while to apply to signed requests.
    deadline = time.monotonic() + 300
    while True:
        code, data = _send(ctx, endpoint, "GET", "/")
        if code != 403 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert code == 200, f"GET / on the domain answered HTTP {code}: {data[:300]!r}"

    mapping = {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
               "mappings": {"properties": {"leg": {"type": "keyword"}}}}
    code, data = _send(ctx, endpoint, "PUT", f"/{INDEX}", json.dumps(mapping).encode())
    assert code == 200, f"creating index {INDEX} answered HTTP {code}: {data[:300]!r}"

    at_limit = _bulk_body("at-limit", PAYLOAD_LIMIT)
    code, data = _send(ctx, endpoint, "POST", "/_bulk", at_limit, "application/x-ndjson")
    del at_limit
    result = _json(code, data, "a _bulk body of exactly the limit")
    assert code == 200, f"a {PAYLOAD_LIMIT}-byte _bulk body answered HTTP {code}: {result!r}"
    item = result["items"][0]["index"]
    assert (result["errors"], item["status"], item["_id"]) == (False, 201, "at-limit"), (
        f"a {PAYLOAD_LIMIT}-byte _bulk body did not create its document: {result!r}"
    )

    over = _bulk_body("over-limit", PAYLOAD_LIMIT + 1)
    code, data = _send(ctx, endpoint, "POST", "/_bulk", over, "application/x-ndjson")
    del over
    # The engine's HTTP layer refuses an oversized body with 413 and an empty response body.
    assert (code, data) == (413, b""), (
        f"a {PAYLOAD_LIMIT + 1}-byte _bulk body answered HTTP {code} {data[:300]!r}, "
        f"expected 413 with an empty body"
    )

    code, data = _send(ctx, endpoint, "GET", f"/{INDEX}/_doc/at-limit")
    kept = _json(code, data, "reading the at-limit document")
    assert (code, kept.get("found"), kept.get("_source")) == (200, True, {"leg": "at-limit"}), (
        f"the document indexed by the at-limit body reads back as HTTP {code} {kept!r}"
    )
    code, data = _send(ctx, endpoint, "GET", f"/{INDEX}/_doc/over-limit")
    absent = _json(code, data, "reading the over-limit document")
    assert (code, absent.get("found")) == (404, False), (
        f"the document in the refused body reads back as HTTP {code} {absent!r}, expected 404"
    )
    code, data = _send(ctx, endpoint, "POST", f"/{INDEX}/_refresh")
    assert code == 200, f"refreshing {INDEX} answered HTTP {code}: {data[:300]!r}"
    code, data = _send(ctx, endpoint, "GET", f"/{INDEX}/_count")
    counted = _json(code, data, "counting the index")
    assert (code, counted.get("count")) == (200, 1), (
        f"the index holds {counted.get('count')!r} documents after one accepted and one refused "
        f"body (HTTP {code}), expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
