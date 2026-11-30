"""function-development-edit-leaves-live-rewrite-until-republished."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-development-edit-leaves-live-rewrite-until-republished"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront"]

@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Editing the published rewrite changes DEVELOPMENT only; LIVE keeps serving the published
    code and the DEVELOPMENT ETag until a republish promotes the edit, each stage tested in its
    own right with its own ETag.
    """
    cf = ctx.client("cloudfront")
    name, etag = _function(ctx, _REWRITE_SRC)
    cf.publish_function(Name=name, IfMatch=etag)
    cfg = {"Comment": "sim2real tenant rewrite v2", "Runtime": "cloudfront-js-2.0"}
    dev_etag = cf.update_function(Name=name, IfMatch=etag, FunctionConfig=cfg,
                                  FunctionCode=_LOWERCASE_SRC.encode("utf-8"))["ETag"]

    live = cf.get_function(Name=name, Stage="LIVE")
    assert live["FunctionCode"].read().decode("utf-8") == _REWRITE_SRC, "LIVE code changed on a DEV edit"
    dev = cf.get_function(Name=name, Stage="DEVELOPMENT")
    assert dev["FunctionCode"].read().decode("utf-8") == _LOWERCASE_SRC, "DEVELOPMENT lost the edit"
    live_etag = cf.describe_function(Name=name, Stage="LIVE")["ETag"]

    uri = "/Basalt-Tenant/"
    out = json.loads(_test(cf, name, live_etag, uri, "LIVE")["FunctionOutput"])["request"]["uri"]
    assert out == "/Basalt-Tenant/index.html", f"LIVE ran {out!r}, expected the published rewrite"
    out = json.loads(_test(cf, name, dev_etag, uri)["FunctionOutput"])["request"]["uri"]
    assert out == "/basalt-tenant/index.html", f"DEVELOPMENT ran {out!r}, expected the edit"
    code, message = _error(lambda: _test(cf, name, dev_etag, uri, "LIVE"))
    assert code == "PreconditionFailed", f"testing LIVE with the DEVELOPMENT ETag returned {code!r}"
    precondition_message = (
        "The request failed because it didn't meet the preconditions in one or more request-header fields."
    )
    assert message == precondition_message, f"expected message {precondition_message!r}, got {message!r}"

    cf.publish_function(Name=name, IfMatch=dev_etag)
    live_etag = cf.describe_function(Name=name, Stage="LIVE")["ETag"]
    out = json.loads(_test(cf, name, live_etag, uri, "LIVE")["FunctionOutput"])["request"]["uri"]
    assert out == "/basalt-tenant/index.html", f"after republish LIVE ran {out!r}"


_LOWERCASE_SRC = """function handler(event) {
    var request = event.request;
    var uri = request.uri.toLowerCase();
    if (uri.endsWith('/')) {
        uri += 'index.html';
    } else if (!uri.includes('.')) {
        uri += '/index.html';
    }
    request.uri = uri;
    return request;
}
"""


#: A viewer-request CloudFront Function that maps a directory-style URI onto its index document
#: before the request reaches the origin.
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
        Tags={"Items": [{"Key": "sim2real", "Value": "true"}]})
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


def _error(fn) -> tuple[str, str]:
    """Run a call AWS refuses; return its (code, message). Raise if the call succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded with {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
