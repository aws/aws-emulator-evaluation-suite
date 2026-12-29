"""test-function-buffer-encodes-utf8-on-runtime-2-and-is-undefined-on-runtime-1."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-buffer-encodes-utf8-on-runtime-2-and-is-undefined-on-runtime-1"
GROUP = "edge-functions"
SERVICES = ["cloudfront"]

_TEXT = "naïve €"

# Line 3 is the first use of Buffer.
_BUFFER_CODE = """
function handler(event) {
    var bytes = Buffer.from(event.request.querystring.t.value, 'utf8');
    event.request.headers['x-b64'] = { value: bytes.toString('base64') };
    event.request.headers['x-hex'] = { value: bytes.toString('hex') };
    event.request.headers['x-size'] = { value: '' + bytes.length };
    return event.request;
}
"""


def _viewer_request(text):
    return json.dumps({
        "version": "1.0", "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.31"},
        "request": {"method": "GET", "uri": "/bytes", "querystring": {"t": {"value": text}},
                    "headers": {"host": {"value": "example.com"}}, "cookies": {}},
    }).encode()


def _drop_function(cf, name):
    """DeleteFunction with the current ETag; a function already gone is done, anything else raises."""
    try:
        cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _run_on(ctx, cf, runtime):
    """Create the Buffer function on ``runtime`` and test its DEVELOPMENT stage with _TEXT."""
    name = ctx.unique_name("sim2real-buffer-")[:64]
    made = cf.create_function(Name=name, FunctionCode=_BUFFER_CODE.encode(),
                              FunctionConfig={"Comment": "sim2real buffer", "Runtime": runtime})
    ctx.on_cleanup(lambda n=name: _drop_function(cf, n))
    return cf.test_function(Name=name, IfMatch=made["ETag"], Stage="DEVELOPMENT",
                            EventObject=_viewer_request(_TEXT))["TestResult"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On cloudfront-js-2.0 Buffer.from(text, 'utf8') yields the UTF-8 bytes, read back as base64, hex
    and byte length; on cloudfront-js-1.0 the same code reports Buffer as not defined.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-javascript-runtime-features.html
    """
    cf = ctx.client("cloudfront")
    raw = _TEXT.encode("utf-8")

    modern = _run_on(ctx, cf, "cloudfront-js-2.0")
    assert modern["FunctionErrorMessage"] == "", f"runtime 2.0 reported {modern['FunctionErrorMessage']!r}"
    headers = json.loads(modern["FunctionOutput"])["request"]["headers"]
    got = {k: headers.get(k, {}).get("value") for k in ("x-b64", "x-hex", "x-size")}
    want = {"x-b64": base64.b64encode(raw).decode(), "x-hex": raw.hex(), "x-size": str(len(raw))}
    assert got == want, f"Buffer encodings were {got!r}, expected {want!r}"

    legacy = _run_on(ctx, cf, "cloudfront-js-1.0")
    assert legacy["FunctionErrorMessage"] == (
        "The CloudFront function associated with the CloudFront distribution is invalid or could "
        'not run. ReferenceError: "Buffer" is not defined in 3'
    ), f"runtime 1.0 reported {legacy['FunctionErrorMessage']!r}"
    assert json.loads(legacy["FunctionOutput"]) == {}, (
        f"runtime 1.0 still produced output {legacy['FunctionOutput']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
