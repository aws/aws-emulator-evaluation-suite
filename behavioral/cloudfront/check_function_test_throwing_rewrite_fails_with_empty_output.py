"""function-test-throwing-rewrite-fails-with-empty-output."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-test-throwing-rewrite-fails-with-empty-output"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront"]

_THROWS_SRC = """function handler(event) {
    var request = event.request;
    request.uri = '/tenant-lookup-failed';
    request.headers['x-tenant-status'] = { value: 'failed' };
    throw new Error('tenant lookup failed');
}
"""


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rewrite that mutates the request and then throws still reports empty output: the mutation
    never reaches FunctionOutput, and FunctionErrorMessage carries the thrown text. A sibling
    function with the same working rewrite, tested with the same event, is the control.
    """
    cf = ctx.client("cloudfront")
    ok_name, ok_etag = _function(ctx, _REWRITE_SRC)
    res = _test(cf, ok_name, ok_etag, "/onyx-test/")
    assert json.loads(res["FunctionOutput"])["request"]["uri"] == "/onyx-test/index.html", (
        f"the control rewrite returned {res['FunctionOutput']!r}"
    )

    name, etag = _function(ctx, _THROWS_SRC, "sim2real-cf-fnthrow-")
    res = _test(cf, name, etag, "/onyx-test/")
    assert json.loads(res["FunctionOutput"]) == {}, (
        f"a throwing function that already mutated the request produced output "
        f"{res['FunctionOutput']!r}, so the mutation leaked past the throw"
    )
    assert "Error: tenant lookup failed" in res["FunctionErrorMessage"], (
        f"FunctionErrorMessage does not carry the thrown error: {res['FunctionErrorMessage']!r}"
    )


#: The fix: a viewer-request CloudFront Function that maps a
#: directory-style URI onto its index document before the request reaches the S3 REST origin.
_REWRITE_SRC = """function handler(event) {
    var request = event.request;
    var uri = request.uri;
    if (uri.endsWith('/')) {
        request.uri += 'index.html';
    } else if (!uri.includes('.')) {
        request.uri += '/index.html';
    }
    return request;
}
"""


def _event(uri: str) -> bytes:
    """A viewer-request test event for the tenant distribution."""
    return json.dumps({
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.7"},
        "request": {"method": "GET", "uri": uri, "headers": {"host": {"value": "tenants.example.com"}},
                    "cookies": {}, "querystring": {"v": {"value": "1"}}},
    }).encode("utf-8")


def _function(ctx, src: str, prefix: str = "sim2real-cf-fn-") -> tuple[str, str]:
    """Create a cloudfront-js-2.0 function in DEVELOPMENT; return (name, ETag). Cleanup registered."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name(prefix)
    made = cf.create_function(Name=name, FunctionConfig={
        "Comment": "sim2real tenant rewrite", "Runtime": "cloudfront-js-2.0",
    }, FunctionCode=src.encode("utf-8"))
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    return name, made["ETag"]


def _drop_function(ctx, name: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _test(cf, name: str, etag: str, uri: str, stage: str = "DEVELOPMENT") -> dict:
    return cf.test_function(Name=name, IfMatch=etag, Stage=stage, EventObject=_event(uri))["TestResult"]


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
