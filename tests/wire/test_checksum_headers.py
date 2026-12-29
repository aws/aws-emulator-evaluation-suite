"""A step's ``input.checksum_headers``: botocore's checksum headers, or its own as authored."""

import botocore.httpsession
import pytest
from botocore.awsrequest import AWSResponse
from botocore.credentials import Credentials

from fidelity_tests_runner.wire.caller import BotocoreCaller, RefusedRequest

EMULATOR = "http://localhost:4566"
CREDS = Credentials("AKIDEXAMPLE", "secret")
DELETE_BODY = "<Delete><Object><Key>k</Key></Object><Quiet>true</Quiet></Delete>"
#: The request headers that carry a checksum, an algorithm, a checksum mode or a trailer.
CHECKSUM_NAMES = ("content-md5", "x-amz-checksum-", "x-amz-sdk-checksum-algorithm", "x-amz-trailer")


class _Raw:
    def __init__(self, body: bytes):
        self._body = body

    def stream(self, *_a, **_k):
        yield self._body

    def read(self, *_a, **_k):
        body, self._body = self._body, b""
        return body


@pytest.fixture
def sent(monkeypatch):
    """Every request botocore would put on the wire, answered 200 with an empty body."""
    requests: list = []

    def send(self, request):
        requests.append(request)
        return AWSResponse(request.url, 200, {}, _Raw(b""))

    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", send)
    return requests


def _step(operation, method, path, *, headers=None, body=None, phase="task", **extra):
    inp = {"method": method, "path": path, "headers": headers or {}, **extra}
    if body is not None:
        inp["body"] = body
    return {"service": "s3", "operation": operation, "phase": phase, "input": inp}


def _authored(*args, **kwargs):
    return _step(*args, checksum_headers="authored", **kwargs)


def _fire(step):
    return BotocoreCaller(EMULATOR, "us-west-2", CREDS).fire("s3", step, step["input"].get("body"))


def _checksums(request) -> dict[str, str]:
    """The request's checksum headers (and Content-Encoding), lower-cased, as text."""
    out = {}
    for k, v in request.headers.items():
        low = k.lower()
        if low.startswith(CHECKSUM_NAMES) or low == "content-encoding":
            out[low] = v.decode("latin-1") if isinstance(v, bytes) else v
    return out


# --------------------------------------------------------------------------- the default


def test_by_default_botocore_adds_its_request_checksum(sent):
    _fire(_step("PutObject", "PUT", "/b/k", body="hello"))
    (request,) = sent
    sent_names = set(_checksums(request)) | {_checksums(request).get("x-amz-trailer", "").lower()}
    assert "x-amz-checksum-crc32" in sent_names


def test_by_default_a_required_checksum_and_the_response_mode_are_added(sent):
    _fire(_step("DeleteObjects", "POST", "/b?delete", body=DELETE_BODY))
    _fire(_step("GetObject", "GET", "/b/k"))
    delete, get = sent
    assert "x-amz-checksum-crc32" in _checksums(delete)
    assert _checksums(get) == {"x-amz-checksum-mode": "ENABLED"}


# --------------------------------------------------------------------------- authored


@pytest.mark.parametrize(
    "operation, method, path, body",
    [
        ("PutObject", "PUT", "/b/k", "hello"),
        ("UploadPart", "PUT", "/b/k?partNumber=1&uploadId=u", "hello"),
        ("DeleteObjects", "POST", "/b?delete", DELETE_BODY),
        ("PutBucketPolicy", "PUT", "/b?policy", '{"Version": "2012-10-17", "Statement": []}'),
        ("GetObject", "GET", "/b/k", None),
    ],
)
def test_authored_with_no_checksum_sends_none(sent, operation, method, path, body):
    """No default CRC32, no checksum a required operation would get, no trailer, no mode."""
    _fire(_authored(operation, method, path, body=body))
    (request,) = sent
    assert _checksums(request) == {}
    if body:
        assert request.body in (body.encode(), body)


@pytest.mark.parametrize(
    "headers",
    [
        {"Content-MD5": "not-the-digest=="},
        {"Content-MD5": "XUFAKrxLKna5cZ2REBfFkg==", "x-amz-checksum-crc32": "AAAAAA=="},
        {"x-amz-checksum-crc32c": "wrong", "x-amz-sdk-checksum-algorithm": "CRC32C"},
        {"x-amz-sdk-checksum-algorithm": "MD4", "x-amz-checksum-md4": "AAAA"},
        {"x-amz-checksum-sha256": "x", "x-amz-checksum-sha1": "y"},
        {"x-amz-sdk-checksum-algorithm": "crc32"},
    ],
)
def test_authored_checksum_headers_are_sent_byte_for_byte(sent, headers):
    """Wrong, unlisted, doubled or lone values go out as recorded, and nothing beside them."""
    _fire(_authored("PutObject", "PUT", "/b/k", headers=headers, body="hello"))
    (request,) = sent
    assert _checksums(request) == {k.lower(): v for k, v in headers.items()}


def test_an_authored_required_checksum_operation_sends_only_its_content_md5(sent):
    md5 = "1B2M2Y8AsgTpgAmY7PhCfg=="
    _fire(_authored("DeleteObjects", "POST", "/b?delete", headers={"Content-MD5": md5}, body="x"))
    (request,) = sent
    assert _checksums(request) == {"content-md5": md5}


def test_an_authored_checksum_mode_is_sent_as_recorded(sent):
    _fire(_authored("GetObject", "GET", "/b/k", headers={"x-amz-checksum-mode": "enabled"}))
    (request,) = sent
    assert _checksums(request) == {"x-amz-checksum-mode": "enabled"}


@pytest.mark.parametrize("placement", ["header", "trailer"])
def test_a_declared_checksum_still_gets_its_algorithm_alone(sent, placement):
    """botocore computes the declared algorithm in place of a recorded flexible checksum."""
    step = _authored(
        "PutObject",
        "PUT",
        "/b/k",
        headers={"x-amz-checksum-crc32": "stale"},
        body="hello",
        checksum={"algorithm": "SHA256", "in": placement},
    )
    _fire(step)
    (request,) = sent
    sent_checksums = _checksums(request)
    assert "x-amz-checksum-crc32" not in sent_checksums
    if placement == "header":
        assert sent_checksums["x-amz-checksum-sha256"] != "stale"
    else:
        assert sent_checksums["x-amz-trailer"] == "x-amz-checksum-sha256"
        assert sent_checksums["content-encoding"] == "aws-chunked"
    assert not any(
        k.startswith("x-amz-checksum-") and k != "x-amz-checksum-sha256" for k in sent_checksums
    )


# --------------------------------------------------------------------------- the refusal


@pytest.mark.parametrize("phase", ["setup", "teardown"])
@pytest.mark.parametrize(
    "operation, method, path, body",
    [
        (
            "PutPublicAccessBlock",
            "PUT",
            "/b?publicAccessBlock",
            "<PublicAccessBlockConfiguration/>",
        ),
        ("PutBucketVersioning", "PUT", "/b?versioning", "<VersioningConfiguration/>"),
        ("DeleteObjects", "POST", "/b?delete", DELETE_BODY),
    ],
)
def test_an_authored_setup_step_without_a_required_checksum_is_refused(
    sent, phase, operation, method, path, body
):
    step = _authored(operation, method, path, body=body, phase=phase)
    with pytest.raises(RefusedRequest, match="requires one"):
        _fire(step)
    assert sent == []


@pytest.mark.parametrize(
    "extra",
    [
        {"headers": {"Content-MD5": "anything=="}},
        {"headers": {"x-amz-checksum-crc32": "AAAAAA=="}},
        {"checksum": {"algorithm": "CRC32", "in": "header"}},
    ],
)
def test_an_authored_setup_step_with_a_checksum_or_a_declared_one_is_sent(sent, extra):
    step = _authored(
        "PutPublicAccessBlock", "PUT", "/b?publicAccessBlock", body="<x/>", phase="setup"
    )
    step["input"].update(extra)
    _fire(step)
    (request,) = sent
    assert _checksums(request)


def test_neither_a_task_step_nor_a_default_setup_step_is_refused(sent):
    """A task step tests the missing checksum; by default botocore adds one."""
    path = "/b?publicAccessBlock"
    _fire(_authored("PutPublicAccessBlock", "PUT", path, body="<x/>"))
    _fire(_step("PutPublicAccessBlock", "PUT", path, body="<x/>", phase="setup"))
    task, default = sent
    assert _checksums(task) == {}
    assert "x-amz-checksum-crc32" in _checksums(default)
