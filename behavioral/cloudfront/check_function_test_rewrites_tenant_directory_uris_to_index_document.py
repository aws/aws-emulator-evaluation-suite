"""function-test-rewrites-tenant-directory-uris-to-index-document."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-test-rewrites-tenant-directory-uris-to-index-document"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront"]

@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A viewer-request rewrite handler maps `/<tenant>/` and `/<tenant>` to
    `/<tenant>/index.html`, leaves an extension URI and the method, headers and querystring
    untouched, and maps `/` to `/index.html` — the rewrite an S3 REST origin needs."""
    cf = ctx.client("cloudfront")
    name, etag = _function(ctx, _REWRITE_SRC)
    cases = {
        "/basalt-tenant/": "/basalt-tenant/index.html",
        "/basalt-tenant": "/basalt-tenant/index.html",
        "/onyx-test/app.js": "/onyx-test/app.js",
        "/": "/index.html",
    }
    for uri, want in cases.items():
        res = _test(cf, name, etag, uri)
        assert res["FunctionErrorMessage"] == "", f"{uri!r} raised {res['FunctionErrorMessage']!r}"
        out = json.loads(res["FunctionOutput"])["request"]
        assert out["uri"] == want, f"{uri!r} rewrote to {out['uri']!r}, expected {want!r}"
        assert (out["method"], out["headers"], out["querystring"]) == (
            "GET", {"host": {"value": "tenants.example.com"}}, {"v": {"value": "1"}}), (
            f"{uri!r} did not preserve the rest of the request: {out!r}"
        )
        assert str(res["ComputeUtilization"]).isdigit(), (
            f"ComputeUtilization reads {res['ComputeUtilization']!r}"
        )
        assert res["FunctionSummary"]["FunctionMetadata"]["Stage"] == "DEVELOPMENT", (
            f"the test ran stage {res['FunctionSummary']['FunctionMetadata']['Stage']!r}"
        )


#: A viewer-request CloudFront Function that maps a directory-style URI onto its index document
#: before the request reaches the S3 REST origin.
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
        Tags={"Items": [{"Key": "sim2real-check", "Value": CHECK}]})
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
