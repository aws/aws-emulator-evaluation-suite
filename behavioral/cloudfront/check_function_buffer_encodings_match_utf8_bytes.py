"""function-buffer-encodings-match-utf8-bytes."""
from __future__ import annotations

import base64
import json
from urllib.parse import quote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-buffer-encodings-match-utf8-bytes"
GROUP = "functions-runtime"
SERVICES = ["cloudfront"]

# The text reaches the function percent-encoded in the query string; a base64 header carries the
# second input. Every result is ASCII, so it travels back in request headers unchanged.
_PROGRAM = """function handler(event) {
    var req = event.request;
    var text = decodeURIComponent(req.querystring.t.value);
    var bytes = Buffer.from(text, 'utf8');
    var incoming = Buffer.from(req.headers['x-b64'].value, 'base64').toString('utf8');
    req.headers['x-hex'] = { value: bytes.toString('hex') };
    req.headers['x-base64'] = { value: bytes.toString('base64') };
    req.headers['x-base64url'] = { value: bytes.toString('base64url') };
    req.headers['x-byte-length'] = { value: String(Buffer.byteLength(text)) };
    req.headers['x-char-length'] = { value: String(text.length) };
    req.headers['x-decoded-uri'] = { value: encodeURIComponent(incoming) };
    req.headers['x-btoa'] = { value: btoa(req.headers['x-ascii'].value) };
    return req;
}
"""


def _safe_undo(undo, *missing_codes: str):
    """Cleanup returning quietly only on ``missing_codes``; every other failure propagates."""

    def invoke() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return invoke


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The Buffer module encodes multi-byte UTF-8 text to the same hex, base64 and unpadded base64url
    as Python, counts bytes rather than characters, and decodes base64 back to the original text.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-javascript-runtime-20.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-fnbuf-")
    token = name.rsplit("-", 1)[-1]
    text = f"naïve→{token}✓"
    second = f"ünïcode~{token}"
    ascii_value = f"user-{token}:pw?{token}"
    raw = text.encode("utf-8")

    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "buffer module probe", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_PROGRAM.encode(),
    )
    ctx.on_cleanup(_safe_undo(
        lambda: cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"]),
        "NoSuchFunctionExists",
    ))
    etag = created["ETag"]
    assert isinstance(etag, str) and etag, f"CreateFunction returned no ETag: {etag!r}"

    event = {
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.25"},
        "request": {
            "method": "GET",
            "uri": "/buffer",
            "querystring": {"t": {"value": quote(text, safe="")}},
            "headers": {
                "x-b64": {"value": base64.b64encode(second.encode("utf-8")).decode()},
                "x-ascii": {"value": ascii_value},
            },
            "cookies": {},
        },
    }
    result = cf.test_function(
        Name=name, IfMatch=etag, Stage="DEVELOPMENT", EventObject=json.dumps(event).encode()
    )["TestResult"]
    problem = result.get("FunctionErrorMessage", "")
    assert problem == "", f"the function raised: {problem!r}"
    headers = json.loads(result["FunctionOutput"])["request"]["headers"]

    want = {
        "x-hex": raw.hex(),
        "x-base64": base64.b64encode(raw).decode(),
        "x-base64url": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        "x-byte-length": str(len(raw)),
        "x-char-length": str(len(text)),
        "x-decoded-uri": quote(second, safe="-_.!~*'()"),
        "x-btoa": base64.b64encode(ascii_value.encode("ascii")).decode(),
    }
    got = {h: headers[h]["value"] if h in headers else None for h in want}
    assert got == want, f"Buffer results {got!r} differ from the expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
