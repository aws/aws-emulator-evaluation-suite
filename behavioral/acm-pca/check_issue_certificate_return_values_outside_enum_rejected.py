"""issue-certificate-return-values-outside-enum-rejected."""
from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.request
import uuid

from behavioral_harness import tags

CHECK = "issue-certificate-return-values-outside-enum-rejected"
GROUP = "protocol"
SERVICES = ["acm-pca"]

_SMITHY_ID = "ACMPrivateCA"
_ABSENT_CA_MESSAGE = "Could not find specified CA"
_PEM_REQUEST = (
    b"-----BEGIN CERTIFICATE REQUEST-----\n"
    b"MIIBAA==\n"
    b"-----END CERTIFICATE REQUEST-----\n"
)


def _cbor_item_head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([(major << 5) | length])
    for extra, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if length < 1 << (8 * width):
            return bytes([(major << 5) | extra]) + length.to_bytes(width, "big")
    raise ValueError(f"length {length} does not fit a CBOR head")


def _to_cbor(value) -> bytes:
    """Definite-length CBOR (RFC 8949) of the dict, list, str, bytes and int a request needs."""
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return _cbor_item_head(0, value) if value >= 0 else _cbor_item_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_item_head(2, len(value)) + value
    if isinstance(value, str):
        utf8 = value.encode("utf-8")
        return _cbor_item_head(3, len(utf8)) + utf8
    if isinstance(value, list):
        return _cbor_item_head(4, len(value)) + b"".join(_to_cbor(v) for v in value)
    if isinstance(value, dict):
        pairs = b"".join(_to_cbor(k) + _to_cbor(v) for k, v in value.items())
        return _cbor_item_head(5, len(value)) + pairs
    raise TypeError(f"no CBOR form for {type(value).__name__}")


def _from_cbor(data: bytes, pos: int = 0):
    """Decode one CBOR item at ``pos``; returns (value, next position)."""
    initial = data[pos]
    major, extra = initial >> 5, initial & 0x1F
    pos += 1
    if major == 7:
        simple = {20: False, 21: True, 22: None}
        if extra in simple:
            return simple[extra], pos
        raise ValueError(f"unsupported CBOR simple value {extra}")
    if extra == 31:
        if major not in (2, 3, 4, 5):
            raise ValueError(f"indefinite length on major type {major}")
        items = []
        while data[pos] != 0xFF:
            item, pos = _from_cbor(data, pos)
            items.append(item)
        pos += 1
        if major == 2:
            return b"".join(items), pos
        if major == 3:
            return "".join(items), pos
        if major == 4:
            return items, pos
        return dict(zip(items[0::2], items[1::2])), pos
    if extra < 24:
        arg = extra
    else:
        width = {24: 1, 25: 2, 26: 4, 27: 8}[extra]
        arg = int.from_bytes(data[pos:pos + width], "big")
        pos += width
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        chunk = bytes(data[pos:pos + arg])
        return (chunk if major == 2 else chunk.decode("utf-8")), pos + arg
    if major == 4:
        out = []
        for _ in range(arg):
            item, pos = _from_cbor(data, pos)
            out.append(item)
        return out, pos
    if major == 5:
        out = {}
        for _ in range(arg):
            key, pos = _from_cbor(data, pos)
            out[key], pos = _from_cbor(data, pos)
        return out, pos
    raise ValueError(f"unsupported CBOR major type {major}")


def _signed_post(ctx, path: str, headers: dict, body: bytes):
    """SigV4-sign and send one POST to the regional endpoint; returns (status, headers, body)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), (
        "the run's environment carried no credentials to sign with"
    )
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    url = ctx.service_url(f"https://acm-pca.{ctx.region}.amazonaws.com") + path
    request = AWSRequest(method="POST", url=url, data=body, headers=dict(headers))
    SigV4Auth(creds, "acm-pca", ctx.region).add_auth(request)
    prepared = request.prepare()
    outgoing = urllib.request.Request(url, data=prepared.body, method="POST", headers=dict(prepared.headers))
    try:
        with urllib.request.urlopen(outgoing, timeout=30) as resp:  # noqa: S310 - https service endpoint
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _call_json(ctx, operation: str, params: dict):
    status, headers, raw = _signed_post(
        ctx,
        "/",
        {"X-Amz-Target": f"{_SMITHY_ID}.{operation}", "Content-Type": "application/x-amz-json-1.1"},
        json.dumps(params).encode("utf-8"),
    )
    assert headers.get("content-type") == "application/x-amz-json-1.1", (
        f"awsJson1_1 {operation} answered content-type {headers.get('content-type')!r}"
    )
    return status, json.loads(raw)


def _call_cbor(ctx, operation: str, params: dict):
    status, headers, raw = _signed_post(
        ctx,
        f"/service/{_SMITHY_ID}/operation/{operation}",
        {"smithy-protocol": "rpc-v2-cbor", "Content-Type": "application/cbor", "Accept": "application/cbor"},
        _to_cbor(params),
    )
    assert headers.get("smithy-protocol") == "rpc-v2-cbor", (
        f"RPC v2 CBOR {operation} answered without the protocol header: {headers!r}"
    )
    assert headers.get("content-type") == "application/cbor", (
        f"RPC v2 CBOR {operation} answered content-type {headers.get('content-type')!r}"
    )
    decoded, end = _from_cbor(raw)
    assert end == len(raw), f"RPC v2 CBOR {operation} body held {len(raw) - end} trailing bytes"
    return status, decoded


def _refusal(label: str, status: int, body) -> tuple:
    """(status, error shape name, message) of a refused answer; an accepted call is a defect."""
    if status == 200:
        raise AssertionError(f"{label}: expected a refusal, the call was accepted with {body!r}")
    assert isinstance(body, dict) and isinstance(body.get("__type"), str), (
        f"{label}: the error body carried no __type: {body!r}"
    )
    return status, body["__type"].rsplit("#", 1)[-1], body.get("message")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """IssueCertificate refuses a ReturnValues outside ARN and CERTIFICATE with a ValidationException
    in both awsJson1_1 and RPC v2 CBOR, while CERTIFICATE passes validation and reaches the CA lookup.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_IssueCertificate.html
    """
    ca_arn = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    assert re.fullmatch(
        rf"arn:aws:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}", ca_arn
    ), f"the absent CA ARN was built malformed: {ca_arn!r}"
    request = {
        "CertificateAuthorityArn": ca_arn,
        "SigningAlgorithm": "SHA256WITHRSA",
        "Validity": {"Value": 30, "Type": "DAYS"},
    }
    as_json = dict(request, Csr=base64.b64encode(_PEM_REQUEST).decode("ascii"))
    as_cbor = dict(request, Csr=_PEM_REQUEST)

    # Legal neighbour: an allowed value clears member validation, so only the absent CA refuses it.
    lookup = (400, "ResourceNotFoundException", _ABSENT_CA_MESSAGE)
    for label, call, params in (("awsJson1_1", _call_json, as_json), ("RPC v2 CBOR", _call_cbor, as_cbor)):
        status, body = call(ctx, "IssueCertificate", dict(params, ReturnValues="CERTIFICATE"))
        got = _refusal(f"{label} ReturnValues=CERTIFICATE", status, body)
        assert got == lookup, f"{label} IssueCertificate with ReturnValues=CERTIFICATE answered {got!r}"

    rejected_value = "PEM"
    expected = (
        400,
        "ValidationException",
        "1 validation error detected: Value at 'returnValues' failed to satisfy constraint: "
        "Member must satisfy enum value set: [CERTIFICATE, ARN]",
    )
    for label, call, params in (("awsJson1_1", _call_json, as_json), ("RPC v2 CBOR", _call_cbor, as_cbor)):
        status, body = call(ctx, "IssueCertificate", dict(params, ReturnValues=rejected_value))
        got = _refusal(f"{label} ReturnValues={rejected_value}", status, body)
        assert got == expected, f"{label} IssueCertificate with ReturnValues={rejected_value!r} answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
