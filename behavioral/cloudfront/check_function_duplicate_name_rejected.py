"""function-duplicate-name-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-duplicate-name-rejected"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront"]

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A duplicate CreateFunction against a function already published to LIVE is rejected with
    FunctionAlreadyExists/409 and an empty message; the function's DEVELOPMENT and LIVE stages --
    code, ETag and the rewrite's TestFunction output -- are unchanged afterward.
    """
    cf = ctx.client("cloudfront")
    name, dev_etag = _function(ctx, _REWRITE_SRC)
    cf.publish_function(Name=name, IfMatch=dev_etag)
    live_etag = cf.describe_function(Name=name, Stage="LIVE")["ETag"]

    try:
        cf.create_function(Name=name, FunctionConfig={
            "Comment": "duplicate", "Runtime": "cloudfront-js-2.0"},
            FunctionCode=b"function handler(event) { return event.request; }")
    except ClientError as exc:
        error = exc.response["Error"]
        http = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        raise AssertionError(f"a duplicate CreateFunction for {name!r} succeeded")
    assert (error["Code"], http) == ("FunctionAlreadyExists", 409), (
        f"the duplicate create returned {error['Code']!r}/{http!r}")
    assert error.get("Message") == "", f"expected an empty message, got {error.get('Message')!r}"

    for stage, expected_etag in (("DEVELOPMENT", dev_etag), ("LIVE", live_etag)):
        got = cf.get_function(Name=name, Stage=stage)
        body = got["FunctionCode"].read().decode("utf-8")
        assert body == _REWRITE_SRC, f"the {stage} code changed: {body[:200]!r}"
        assert got["ETag"] == expected_etag, f"the {stage} ETag changed: {got['ETag']!r} != {expected_etag!r}"
        result = _test(cf, name, expected_etag, "/tenants/acme", stage=stage)
        assert result["FunctionErrorMessage"] == "", (
            f"{stage} TestFunction reported an error after the rejected duplicate: "
            f"{result['FunctionErrorMessage']!r}")
        rewritten = json.loads(result["FunctionOutput"])["request"]["uri"]
        assert rewritten == "/tenants/acme/index.html", (
            f"{stage} rewrite output changed after the rejected duplicate: {rewritten!r}")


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
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchFunctionExists":
            return
        raise
    cf.delete_function(Name=name, IfMatch=etag)


def _test(cf, name: str, etag: str, uri: str, stage: str = "DEVELOPMENT") -> dict:
    return cf.test_function(Name=name, IfMatch=etag, Stage=stage, EventObject=_event(uri))["TestResult"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
