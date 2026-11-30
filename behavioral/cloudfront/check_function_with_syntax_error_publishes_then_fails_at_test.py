"""function-with-syntax-error-publishes-then-fails-at-test."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-with-syntax-error-publishes-then-fails-at-test"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront"]

_BROKEN_SRC = "function handler(event) { var request = event.request; return request "


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function with an unterminated body is accepted by CreateFunction and PublishFunction alike;
    only TestFunction, on both the DEVELOPMENT and LIVE stage, reports the SyntaxError, with an empty
    FunctionOutput. A working rewrite, tested alongside, is the control.
    """
    cf = ctx.client("cloudfront")
    ok_name, ok_etag = _function(ctx, _REWRITE_SRC)
    res = _test(cf, ok_name, ok_etag, "/basalt-tenant/")
    assert json.loads(res["FunctionOutput"])["request"]["uri"] == "/basalt-tenant/index.html", (
        f"the control rewrite returned {res['FunctionOutput']!r}"
    )

    name, etag = _function(ctx, _BROKEN_SRC, "sim2real-cf-fnbad-")
    summary = cf.describe_function(Name=name)["FunctionSummary"]
    assert summary["Status"] == "UNPUBLISHED", f"the broken function was stored as {summary['Status']!r}"
    pub = cf.publish_function(Name=name, IfMatch=etag)["FunctionSummary"]
    assert (pub["Status"], pub["FunctionMetadata"]["Stage"]) == ("UNASSOCIATED", "LIVE"), (
        f"publishing the broken function returned {pub['Status']!r}/{pub['FunctionMetadata']['Stage']!r}"
    )
    for stage in ("DEVELOPMENT", "LIVE"):
        stage_etag = cf.describe_function(Name=name, Stage=stage)["ETag"]
        res = _test(cf, name, stage_etag, "/basalt-tenant/", stage)
        assert json.loads(res["FunctionOutput"]) == {}, (
            f"the broken function produced output at {stage}: {res['FunctionOutput']!r}"
        )
        assert "SyntaxError" in res["FunctionErrorMessage"], (
            f"{stage} test did not report a SyntaxError: {res['FunctionErrorMessage']!r}"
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
    }, FunctionCode=src.encode("utf-8"),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})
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
