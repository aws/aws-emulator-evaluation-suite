"""A step's ``input.auth``: SigV4 in the Authorization header, none, or a query signature."""

import base64
import hashlib
import hmac
import socket
import threading
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import botocore.httpsession
import pytest
from botocore.awsrequest import AWSResponse
from botocore.credentials import Credentials

from fidelity_tests_runner.wire.auth import AUTH_MODES, auth_defect, redact_query_auth
from fidelity_tests_runner.wire.caller import BotocoreCaller, RefusedRequest, sigv4_encoded_query
from fidelity_tests_runner.wire.replay import replayable_reason

EMULATOR = "http://localhost:4566"


CREDS = Credentials("AKIDEXAMPLE", "secret")


QUERY_AUTH = {"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-SignedHeaders"}


class _Raw:
    def __init__(self, body: bytes):
        self._body = body

    def stream(self, *_a, **_k):
        yield self._body

    def read(self, *_a, **_k):
        body, self._body = self._body, b""
        return body


class _Sent(list):
    status = 200


@pytest.fixture
def sent(monkeypatch):
    """Every request botocore would put on the wire, answered ``status`` with an empty body."""
    requests = _Sent()

    def send(self, request):
        requests.append(request)
        return AWSResponse(request.url, requests.status, {}, _Raw(b""))

    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", send)
    return requests


def _wire(request) -> tuple:
    """A request as sent, less what changes per send: the date, signature and invocation id."""
    volatile = {"x-amz-date", "authorization", "amz-sdk-invocation-id"}
    headers = sorted(
        (k.lower(), v) for k, v in request.headers.items() if k.lower() not in volatile
    )
    return request.method, request.url, headers, request.body


def _step(service, operation, method, path, *, auth=None, headers=None, body=None):
    step = {
        "service": service,
        "operation": operation,
        "input": {"method": method, "path": path, "headers": headers or {}},
    }
    if body is not None:
        step["input"]["body"] = body
    if auth is not None:
        step["input"]["auth"] = auth
    return step


def _fire(step, endpoint=EMULATOR, creds=CREDS):
    return BotocoreCaller(endpoint, "us-west-2", creds).fire(
        step["service"], step, step["input"].get("body")
    )


def _query(request) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(request.url).query, keep_blank_values=True))


def _text(value) -> str:
    return value.decode("latin-1") if isinstance(value, bytes) else value


@pytest.mark.parametrize(
    "service, operation, method, path, headers, body",
    [
        ("s3", "PutObject", "PUT", "/b/k", {"x-amz-meta-a": "1"}, "hello"),
        (
            "ec2",
            "DescribeVpcs",
            "POST",
            "/",
            {},
            {"Action": "DescribeVpcs", "Version": "2016-11-15"},
        ),
        (
            "dynamodb",
            "ListTables",
            "POST",
            "/",
            {"X-Amz-Target": "DynamoDB_20120810.ListTables"},
            {},
        ),
        ("lambda", "GetFunction", "GET", "/2015-03-31/functions/f", {}, None),
    ],
)
def test_an_explicit_sigv4_step_is_sent_as_one_without_auth(
    sent, service, operation, method, path, headers, body
):
    for auth in (None, "sigv4"):
        _fire(_step(service, operation, method, path, auth=auth, headers=headers, body=body))
    default, explicit = sent
    assert _wire(default) == _wire(explicit)
    assert _text(explicit.headers["Authorization"]).startswith("AWS4-HMAC-SHA256 Credential=")
    assert not QUERY_AUTH & set(_query(explicit))


@pytest.mark.parametrize(
    "service, operation, method, path, body",
    [
        ("s3", "GetObject", "GET", "/b/k", None),
        ("sqs", "ListQueues", "POST", "/", {"Action": "ListQueues", "Version": "2012-11-05"}),
        ("dynamodb", "ListTables", "POST", "/", {}),
    ],
)
def test_unsigned_sends_no_signature(sent, service, operation, method, path, body):
    headers = {"X-Amz-Target": "DynamoDB_20120810.ListTables"} if service == "dynamodb" else {}
    step = _step(service, operation, method, path, auth="unsigned", headers=headers, body=body)
    _fire(step, creds=Credentials("AKIDEXAMPLE", "secret", "token"))
    (request,) = sent
    assert "Authorization" not in request.headers
    assert "X-Amz-Security-Token" not in request.headers
    query = _query(request)
    assert not QUERY_AUTH & set(query) and "X-Amz-Security-Token" not in query


def test_presigned_query_signs_the_query_and_sends_other_headers_outside_it(sent):
    step = _step(
        "s3",
        "GetObject",
        "GET",
        "/b/k?X-Amz-Signature=recorded&versionId=v1",
        auth="presigned-query",
        headers={"Origin": "https://app.example.com", "Range": "bytes=0-1"},
    )
    _fire(step, creds=Credentials("AKIDEXAMPLE", "secret", "token"))
    (request,) = sent
    query = _query(request)
    assert "Authorization" not in request.headers
    assert QUERY_AUTH <= set(query) and query["X-Amz-Signature"] != "recorded"
    assert query["versionId"] == "v1" and query["X-Amz-Security-Token"] == "token"
    assert query["X-Amz-Expires"] == "3600"
    signed = query["X-Amz-SignedHeaders"].split(";")
    assert "range" in signed  # a modelled header, as the presigner signs a parameter
    assert "origin" not in signed
    assert _text(request.headers["Origin"]) == "https://app.example.com"


def test_presigned_query_signs_a_modelled_header_map_and_keeps_the_body(sent):
    step = _step(
        "s3",
        "PutObject",
        "PUT",
        "/b/k",
        auth="presigned-query",
        headers={"x-amz-meta-name": "résumé", "Origin": "https://app.example.com"},
        body="hello",
    )
    _fire(step)
    (request,) = sent
    signed = _query(request)["X-Amz-SignedHeaders"].split(";")
    assert "x-amz-meta-name" in signed and "origin" not in signed
    assert request.body == b"hello"
    assert request.headers["x-amz-meta-name"] == "résumé".encode("latin-1")


@pytest.mark.parametrize(
    "service, operation, headers, body",
    [
        ("dynamodb", "ListTables", {"X-Amz-Target": "DynamoDB_20120810.ListTables"}, {"Limit": 1}),
        ("sqs", "ListQueues", {}, {"Action": "ListQueues", "Version": "2012-11-05"}),
    ],
)
def test_presigned_query_refuses_a_body_a_non_s3_signer_would_sign(
    sent, service, operation, headers, body
):
    step = _step(
        service, operation, "POST", "/", auth="presigned-query", headers=headers, body=body
    )
    with pytest.raises(RefusedRequest, match="body"):
        _fire(step)
    assert sent == []


@pytest.mark.parametrize(
    "path, extra, match",
    [
        ("/b/k?x=1&x=2", {}, "repeats a key"),
        ("/b/k", {"checksum": {"algorithm": "CRC32", "in": "header"}}, "checksum"),
    ],
)
def test_presigned_query_refuses_what_its_query_signature_cannot_carry(sent, path, extra, match):
    step = _step("s3", "PutObject", "PUT", path, auth="presigned-query", body="x")
    step["input"].update(extra)
    with pytest.raises(RefusedRequest, match=match):
        _fire(step)
    assert sent == []


@pytest.mark.parametrize(
    "operation, method, body", [("PutObject", "PUT", "hello"), ("GetObject", "GET", None)]
)
def test_presigned_query_sends_no_checksum_the_presigner_would_not(sent, operation, method, body):
    _fire(_step("s3", operation, method, "/b/k", auth="presigned-query", body=body))
    (request,) = sent
    names = {k.lower() for k in request.headers}
    signed = set(_query(request)["X-Amz-SignedHeaders"].split(";"))
    for checksum in ("x-amz-checksum-crc32", "x-amz-sdk-checksum-algorithm", "x-amz-checksum-mode"):
        assert checksum not in names and checksum not in signed


def test_a_recorded_signature_does_not_count_as_a_repeated_key():
    step = _step("s3", "GetObject", "GET", "/b/k?X-Amz-Signature=a&X-Amz-Signature=b")
    step["input"]["auth"] = "presigned-query"
    assert auth_defect(step) is None
    step["input"]["path"] = "/b/k?x=1&x=2"
    assert "repeats a key" in auth_defect(step)


def test_a_presigned_step_lost_in_transport_names_no_credential():
    """botocore's transport errors carry the request URL, here a presigned one."""
    creds = Credentials("AKIDEXAMPLE", "secret", "SESSIONTOKEN")
    step = _step("s3", "GetObject", "GET", "/b/k", auth="presigned-query")
    response = _fire(step, endpoint="http://127.0.0.1:9", creds=creds)
    error = response.transport_error
    assert response.status is None and "X-Amz-Signature=REDACTED" in error
    for secret in ("SESSIONTOKEN", "AKIDEXAMPLE"):
        assert secret not in error
    assert (
        redact_query_auth("u?x-amz-security-token=t&a=1") == "u?x-amz-security-token=REDACTED&a=1"
    )


def test_a_query_protocol_presign_records_its_parameters_in_the_path(sent):
    path = "/?Action=GetCallerIdentity&Version=2011-06-15"
    _fire(_step("sts", "GetCallerIdentity", "GET", path, auth="presigned-query"))
    (request,) = sent
    query = _query(request)
    assert query["Action"] == "GetCallerIdentity" and "X-Amz-Signature" in query
    assert "Authorization" not in request.headers and not request.body


def test_botocores_own_presigning_still_signs_through_the_caller(sent):
    """botocore presigns positionally (EC2's CopySnapshot URL, ``generate_presigned_url``)."""
    caller = BotocoreCaller(EMULATOR, "us-west-2", CREDS)
    url = caller.client("s3").generate_presigned_url(
        "get_object", Params={"Bucket": "b", "Key": "k"}
    )
    assert "Signature" in url
    body = {"Action": "CopySnapshot", "Version": "2016-11-15", "SourceRegion": "us-east-1"}
    body["SourceSnapshotId"] = "snap-1"
    caller.fire("ec2", _step("ec2", "CopySnapshot", "POST", "/", body=body), body)
    (request,) = sent
    assert "PresignedUrl" in _text(request.body)


@pytest.mark.parametrize(
    "operation, method, headers, body",
    [
        ("GetObject", "GET", {}, None),
        ("PutObject", "PUT", {"x-amz-meta-name": "résumé", "Origin": "https://a.example"}, "hi"),
    ],
)
def test_presigned_query_signs_a_valid_query_signature(sent, operation, method, headers, body):
    _fire(
        _step("s3", operation, method, "/b/k", auth="presigned-query", headers=headers, body=body)
    )
    (request,) = sent
    query = _query(request)
    url = urlsplit(request.url)
    pairs = [(k, v) for k, v in parse_qsl(url.query) if k != "X-Amz-Signature"]
    sent_headers = {k.lower(): _text(v) for k, v in request.headers.items()}
    sent_headers["host"] = url.netloc
    headers = [(k, sent_headers[k]) for k in query["X-Amz-SignedHeaders"].split(";")]
    signature = _signature(
        method, url.path, pairs, headers, "UNSIGNED-PAYLOAD", query["X-Amz-Date"], "s3"
    )
    assert query["X-Amz-Signature"] == signature


def test_an_unknown_auth_mode_is_a_fixture_defect():
    assert auth_defect({"input": {}}) is None
    for mode in AUTH_MODES:
        assert auth_defect({"service": "s3", "input": {"auth": mode}}) is None
    assert "input.auth" in auth_defect({"input": {"auth": "sigv4a"}})
    doc = {
        "schema": "sim2real-fixture/v3",
        "id": "x",
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "s3",
                "operation": "ListBuckets",
                "input": {"method": "GET", "path": "/", "auth": "sigv2"},
                "output": {"status": 200},
            }
        ],
    }
    assert "input.auth" in replayable_reason(doc)
    doc["steps"][0]["input"]["auth"] = "unsigned"
    assert replayable_reason(doc) is None
    doc["steps"][0]["input"].update(auth="presigned-query", path="/?x=1&x=2")
    assert "repeats a key" in replayable_reason(doc)
    doc["steps"][0]["input"].update(path="/?x=1", checksum={"algorithm": "CRC32", "in": "header"})
    assert "checksum" in replayable_reason(doc)


# --------------------------------------------------------------------------- SigV2 in the query


def _sigv2(method, resource, expires, secret="secret"):
    """S3's SigV2 query signature over a request with no Content-MD5, type or x-amz-* header."""
    to_sign = f"{method}\n\n\n{expires}\n{resource}"
    return base64.b64encode(hmac.new(secret.encode(), to_sign.encode(), hashlib.sha1).digest())


@pytest.mark.parametrize(
    "method, operation, path, resource",
    [
        ("GET", "GetObject", "/b/k", "/b/k"),
        ("HEAD", "HeadObject", "/b/k?versionId=v1", "/b/k?versionId=v1"),
    ],
)
def test_presigned_query_sigv2_signs_s3s_sigv2_query_signature(
    sent, method, operation, path, resource
):
    step = _step("s3", operation, method, path, auth="presigned-query-sigv2")
    _fire(step)
    (request,) = sent
    query = _query(request)
    assert "Authorization" not in request.headers
    assert not QUERY_AUTH & set(query) and "X-Amz-Signature" not in query
    assert query["AWSAccessKeyId"] == "AKIDEXAMPLE"
    assert query["Signature"].encode() == _sigv2(method, resource, query["Expires"])
    for checksum in ("x-amz-checksum-crc32", "x-amz-checksum-mode"):
        assert checksum not in {k.lower() for k in request.headers}


def test_presigned_query_sigv2_replaces_a_recorded_signature_and_carries_the_token(sent):
    path = "/b/k?AWSAccessKeyId=OLD&Expires=1&Signature=recorded&response-content-type=a%2Fb"
    step = _step("s3", "GetObject", "GET", path, auth="presigned-query-sigv2")
    _fire(step, creds=Credentials("AKIDEXAMPLE", "secret", "token"))
    (request,) = sent
    pairs = parse_qsl(urlsplit(request.url).query, keep_blank_values=True)
    names = [k for k, _ in pairs]
    assert len(names) == len(set(names))
    query = dict(pairs)
    assert query["AWSAccessKeyId"] == "AKIDEXAMPLE" and query["Signature"] != "recorded"
    assert query["x-amz-security-token"] == "token" and query["Expires"] != "1"
    assert query["response-content-type"] == "a/b"


def test_presigned_query_sigv2_signs_s3_only_and_redacts_its_signature():
    step = _step("sqs", "ListQueues", "GET", "/", auth="presigned-query-sigv2")
    assert "S3" in auth_defect(step)
    assert (
        auth_defect(_step("s3", "GetObject", "GET", "/b/k", auth="presigned-query-sigv2")) is None
    )
    assert (
        redact_query_auth("u?AWSAccessKeyId=AKID&Expires=9&Signature=abc%2B")
        == "u?AWSAccessKeyId=REDACTED&Expires=9&Signature=REDACTED"
    )


# --------------------------------------------------------------------------- the query bytes


@pytest.mark.parametrize(
    "query, expected",
    [
        ("delimiter=/&prefix=a/b", "delimiter=%2F&prefix=a%2Fb"),
        ("k=arn:aws:s3:::b&m=*", "k=arn%3Aaws%3As3%3A%3A%3Ab&m=%2A"),
        ("prefix=résumé&n=日", "prefix=r%C3%A9sum%C3%A9&n=%E6%97%A5"),
        ("prefix=a%2Fb&x=a+b&t=x==", "prefix=a%2Fb&x=a+b&t=x%3D%3D"),
        ("acl&list-type=2&a.b_c~d-e=", "acl&list-type=2&a.b_c~d-e="),
        ("", ""),
    ],
)
def test_a_recorded_query_is_percent_encoded_as_sigv4_signs_it(query, expected):
    assert sigv4_encoded_query(query) == expected


def test_a_query_with_a_slash_colon_star_and_non_ascii_is_sent_encoded_and_validly_signed():
    """The signature AWS computes over the decoded and re-encoded query is the one sent."""
    server = _RawServer()
    path = "/b?list-type=2&delimiter=/&prefix=a:b*c/r%C3%A9&start-after=é+x"
    response = _fire(_step("s3", "ListObjectsV2", "GET", path), server.url)
    server.thread.join(5)
    assert response.status == 200
    target = server.head.split(b"\r\n")[0].split(b" ")[1].decode("ascii")
    assert target == (
        "/b?list-type=2&delimiter=%2F&prefix=a%3Ab%2Ac%2Fr%C3%A9&start-after=%C3%A9+x"
    )
    received = _received(server)
    signed = received["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
    # AWS reads "+" as itself in a SigV4 query; parse_qsl would read it as a space.
    pairs = [
        (unquote(k), unquote(v))
        for k, _, v in (p.partition("=") for p in urlsplit(target).query.split("&"))
    ]
    signature = _signature(
        "GET",
        "/b",
        pairs,
        [(k, received[k]) for k in signed],
        received["x-amz-content-sha256"],
        received["x-amz-date"],
        "s3",
    )
    assert received["authorization"].endswith(f"Signature={signature}")


# --------------------------------------------------------------------------- CORS preflight


def test_an_options_step_is_sent_as_an_unsigned_preflight_with_only_its_headers(sent):
    headers = {
        "Origin": "https://app.example.com",
        "Access-Control-Request-Method": "PUT",
        "Access-Control-Request-Headers": "content-type,x-amz-meta-a",
    }
    step = _step("s3", "GetObject", "OPTIONS", "/b/k", auth="unsigned", headers=headers)
    _fire(step, creds=Credentials("AKIDEXAMPLE", "secret", "token"))
    (request,) = sent
    assert request.method == "OPTIONS"
    assert urlsplit(request.url).path == "/b/k"
    names = {k.lower() for k in request.headers}
    assert {"authorization", "x-amz-security-token", "x-amz-checksum-mode"}.isdisjoint(names)
    assert not {n for n in names if n.startswith("x-amz-checksum")}
    for name, value in headers.items():
        assert _text(request.headers[name]) == value
    assert not request.body


def test_an_options_step_must_be_unsigned_and_send_no_body(sent):
    signed = _step("s3", "GetObject", "OPTIONS", "/b/k", headers={"Origin": "https://a.example"})
    assert "unsigned" in auth_defect(signed)
    with pytest.raises(RefusedRequest, match="unsigned"):
        _fire(signed)
    with_body = _step("s3", "PutObject", "OPTIONS", "/b/k", auth="unsigned", body="x")
    with pytest.raises(RefusedRequest, match="no body"):
        _fire(with_body)
    assert sent == []
    doc = {
        "schema": "sim2real-fixture/v3",
        "id": "x",
        "steps": [{**signed, "index": 1, "phase": "task", "output": {"status": 200}}],
    }
    assert "unsigned" in replayable_reason(doc)
    doc["steps"][0]["input"]["auth"] = "unsigned"
    assert replayable_reason(doc) is None


def _signature(method, path, query, headers, payload, amz_date, service, encoding="latin-1"):
    """SigV4 over ``headers`` given in canonical form, their bytes read as ``latin-1``.

    No value is folded here: each test writes the canonical value it expects. ``encoding="utf-8"``
    hashes the canonical request as UTF-8 text instead, a signature S3 refuses.
    """
    canonical_query = "&".join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(query)
    )
    canonical = sorted((k.lower(), v) for k, v in headers)
    canonical_request = "\n".join(
        [
            method,
            path,
            canonical_query,
            "".join(f"{k}:{v}\n" for k, v in canonical),
            ";".join(k for k, _ in canonical),
            payload,
        ]
    )
    scope = f"{amz_date[:8]}/us-west-2/{service}/aws4_request"
    to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode(encoding)).hexdigest(),
        ]
    )
    key = ("AWS4" + CREDS.secret_key).encode()
    for part in (amz_date[:8], "us-west-2", service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()


class _RawServer:
    """One loopback connection read as raw bytes, answered 200 with an empty body."""

    def __init__(self):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        self.head = b""
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        conn, _ = self.sock.accept()
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            self.head = data.split(b"\r\n\r\n", 1)[0]
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        self.sock.close()


def _received(server) -> dict[str, str]:
    """The request head's header values as their bytes (read as Latin-1), trimmed."""
    lines = server.head.split(b"\r\n")[1:]
    fields = [line.decode("latin-1").split(":", 1) for line in lines]
    return {k.lower(): v.strip() for k, v in fields}


def test_a_latin1_and_a_tab_header_value_are_signed_over_the_bytes_sent():
    """Latin-1 bytes on the wire and in the canonical request; an interior tab folds to a space."""
    server = _RawServer()
    headers = {"x-amz-meta-name": "résumé", "x-amz-meta-tab": "a\tb", "x-amz-meta-runs": " x   y "}
    response = _fire(_step("s3", "HeadObject", "HEAD", "/b/k", headers=headers), server.url)
    server.thread.join(5)
    assert response.status == 200
    lines = server.head.split(b"\r\n")[1:]
    assert b"x-amz-meta-name: r\xe9sum\xe9" in lines
    assert b"x-amz-meta-tab: a\tb" in lines
    received = _received(server)
    authorization = received["authorization"]
    signed = authorization.split("SignedHeaders=")[1].split(",")[0].split(";")
    assert {"x-amz-meta-name", "x-amz-meta-tab", "x-amz-meta-runs"} <= set(signed)
    # The canonical values SigV4 Trimall gives, written out rather than computed.
    canonical = {k: received[k] for k in signed}
    canonical |= {
        "x-amz-meta-name": "r\xe9sum\xe9",
        "x-amz-meta-tab": "a b",
        "x-amz-meta-runs": "x y",
    }
    request = (
        "HEAD",
        "/b/k",
        [],
        list(canonical.items()),
        received["x-amz-content-sha256"],
        received["x-amz-date"],
        "s3",
    )
    assert authorization.endswith(f"Signature={_signature(*request)}")
    assert not authorization.endswith(f"Signature={_signature(*request, encoding='utf-8')}")


def test_a_value_latin1_cannot_encode_is_sent_and_signed_as_utf8_beside_a_latin1_one():
    server = _RawServer()
    headers = {"x-amz-meta-name": "résumé", "x-amz-meta-cjk": "日本"}
    _fire(_step("s3", "HeadObject", "HEAD", "/b/k", headers=headers), server.url)
    server.thread.join(5)
    lines = server.head.split(b"\r\n")[1:]
    assert b"x-amz-meta-name: r\xe9sum\xe9" in lines
    assert "x-amz-meta-cjk: 日本".encode() in lines
    received = [line.decode("latin-1").split(":", 1) for line in lines]
    received = {k.lower(): v.strip() for k, v in received}
    signed = received["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
    signature = _signature(
        "HEAD",
        "/b/k",
        [],
        [(k, received[k]) for k in signed],
        received["x-amz-content-sha256"],
        received["x-amz-date"],
        "s3",
    )
    assert received["authorization"].endswith(f"Signature={signature}")


def test_a_signer_hashing_utf8_sends_the_utf8_it_signed(monkeypatch):
    """SigV4a and S3 Express hash values as UTF-8; such a step sends what its signature covers."""
    import fidelity_tests_runner.wire.caller as caller

    monkeypatch.setattr(caller, "_WIRE_BYTES_SIGNERS", {})
    server = _RawServer()
    _fire(
        _step("s3", "HeadObject", "HEAD", "/b/k", headers={"x-amz-meta-name": "résumé"}), server.url
    )
    server.thread.join(5)
    lines = server.head.split(b"\r\n")[1:]
    assert "x-amz-meta-name: résumé".encode() in lines
    received = [line.decode("latin-1").split(":", 1) for line in lines]
    received = {k.lower(): v.strip() for k, v in received}
    signed = received["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
    request = (
        "HEAD",
        "/b/k",
        [],
        [(k, received[k]) for k in signed],
        received["x-amz-content-sha256"],
        received["x-amz-date"],
        "s3",
    )
    assert received["authorization"].endswith(f"Signature={_signature(*request)}")


def test_a_refusal_keeps_its_type_and_names_no_credential(sent):
    class GuardRefusal(RefusedRequest):
        pass

    caller = BotocoreCaller(EMULATOR, "us-west-2", CREDS)
    client = caller.client("s3")

    def refuse(**_kw):
        raise GuardRefusal("refused https://h/b/k?X-Amz-Signature=abc&X-Amz-Credential=AKIDEXAMPLE")

    client.meta.events.register_first("before-call.s3.GetObject", refuse)
    with pytest.raises(GuardRefusal) as refused:
        caller.fire("s3", _step("s3", "GetObject", "GET", "/b/k"), None)
    assert "abc" not in str(refused.value) and "AKIDEXAMPLE" not in str(refused.value)
