"""function-crypto-digests-match-recomputed-hash-and-hmac."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-crypto-digests-match-recomputed-hash-and-hmac"
GROUP = "functions"
SERVICES = ["cloudfront"]

_SOURCE = """const crypto = require('crypto');

function handler(event) {
    const req = event.request;
    const subject = req.uri + '|' + req.querystring.nonce.value;
    const secret = req.headers['x-signing-secret'].value;
    const split = crypto.createHash('sha256');
    split.update(req.uri);
    split.update('|' + req.querystring.nonce.value);
    req.headers['x-d-sha256-hex'] = {value: crypto.createHash('sha256').update(subject).digest('hex')};
    req.headers['x-d-sha256-split'] = {value: split.digest('hex')};
    req.headers['x-d-sha1-base64'] = {value: crypto.createHash('sha1').update(subject).digest('base64')};
    req.headers['x-d-md5-base64url'] = {value: crypto.createHash('md5').update(subject).digest('base64url')};
    req.headers['x-d-hmac-sha256-hex'] = {value: crypto.createHmac('sha256', secret).update(subject).digest('hex')};
    req.headers['x-d-hmac-md5-base64'] = {value: crypto.createHmac('md5', secret).update(subject).digest('base64')};
    delete req.headers['x-signing-secret'];
    return req;
}
"""


def _drop(cf, name: str) -> None:
    """Delete the function at its current ETag; NoSuchFunctionExists means already gone."""
    try:
        current = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
        cf.delete_function(Name=name, IfMatch=current)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """The crypto module of a CloudFront function computes a SHA-256 hex digest (in one update and
    in two), a SHA-1 base64 digest, an MD5 base64url digest, an HMAC-SHA256 hex and an HMAC-MD5
    base64 that equal the same values computed locally over this run's input.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-javascript-runtime-20.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cfcrypto-")
    nonce = ctx.unique_name("n-")
    secret = ctx.unique_name("s-")
    uri = f"/assets/{nonce}/index.html"

    made = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "digest helpers", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_SOURCE.encode(),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(lambda n=name: _drop(cf, n))
    stage = made["FunctionSummary"]["FunctionMetadata"]["Stage"]
    assert stage == "DEVELOPMENT", f"a new function is in stage {stage!r}, expected DEVELOPMENT"

    event = {
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.7"},
        "request": {
            "method": "GET",
            "uri": uri,
            "querystring": {"nonce": {"value": nonce}},
            "headers": {
                "host": {"value": "www.example.com"},
                "x-signing-secret": {"value": secret},
            },
            "cookies": {},
        },
    }
    result = cf.test_function(
        Name=name, IfMatch=made["ETag"], Stage="DEVELOPMENT",
        EventObject=json.dumps(event).encode(),
    )["TestResult"]
    failure = result.get("FunctionErrorMessage", "")
    assert failure == "", f"the function failed under test: {failure!r}"
    returned = json.loads(result["FunctionOutput"])["request"]
    got = {k: v["value"] for k, v in returned["headers"].items() if k.startswith("x-d-")}

    subject = f"{uri}|{nonce}".encode()
    key = secret.encode()
    want = {
        "x-d-sha256-hex": hashlib.sha256(subject).hexdigest(),
        "x-d-sha256-split": hashlib.sha256(subject).hexdigest(),
        "x-d-sha1-base64": base64.b64encode(hashlib.sha1(subject).digest()).decode(),
        "x-d-md5-base64url": _b64url(hashlib.md5(subject).digest()),
        "x-d-hmac-sha256-hex": hmac.new(key, subject, hashlib.sha256).hexdigest(),
        "x-d-hmac-md5-base64": base64.b64encode(hmac.new(key, subject, hashlib.md5).digest()).decode(),
    }
    wrong = {h: (got.get(h), v) for h, v in want.items() if got.get(h) != v}
    assert not wrong, f"digests differ from the local computation (got, expected): {wrong!r}"
    assert set(got) == set(want), f"the function set digest headers {sorted(got)!r}"
    assert "x-signing-secret" not in returned["headers"], (
        f"the header the function deleted is still present: {sorted(returned['headers'])!r}"
    )
    assert returned["uri"] == uri, f"the returned uri {returned['uri']!r} differs from {uri!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
