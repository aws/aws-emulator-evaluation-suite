"""function-live-stage-before-publish-rejected."""

from __future__ import annotations

import json
import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-live-stage-before-publish-rejected"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront"]

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Before PublishFunction, Describe/TestFunction on LIVE are NoSuchFunctionExists while
    DEVELOPMENT describes; after publishing LIVE describes as UNASSOCIATED, ListFunctions lists the
    name once per stage, and deleting the function removes the LIVE stage too."""
    cf = ctx.client("cloudfront")
    name, etag = _function(ctx, _REWRITE_SRC)
    dev = cf.describe_function(Name=name)["FunctionSummary"]
    assert (dev["Status"], dev["FunctionMetadata"]["Stage"]) == ("UNPUBLISHED", "DEVELOPMENT"), (
        f"a new function describes as {dev['Status']!r}/{dev['FunctionMetadata']['Stage']!r}"
    )
    missing = "The specified function does not exist."
    code, message = _error(lambda: cf.describe_function(Name=name, Stage="LIVE"))
    assert code == "NoSuchFunctionExists", f"describing LIVE before publish returned {code!r}"
    assert message == missing, f"describing LIVE before publish said {message!r}, expected {missing!r}"
    code, message = _error(lambda: _test(cf, name, etag, "/onyx-test/", "LIVE"))
    assert code == "NoSuchFunctionExists", f"testing LIVE before publish returned {code!r}"
    assert message == missing, f"testing LIVE before publish said {message!r}, expected {missing!r}"

    cf.publish_function(Name=name, IfMatch=etag)
    live = cf.describe_function(Name=name, Stage="LIVE")["FunctionSummary"]
    assert (live["Status"], live["FunctionMetadata"]["Stage"]) == ("UNASSOCIATED", "LIVE"), (
        f"after publish LIVE describes as {live['Status']!r}/{live['FunctionMetadata']['Stage']!r}"
    )
    stages = []
    marker = None
    while True:
        page = cf.list_functions(**({"Marker": marker} if marker else {}))["FunctionList"]
        stages += [i["FunctionMetadata"]["Stage"] for i in page.get("Items") or [] if i["Name"] == name]
        marker = page.get("NextMarker")
        if not marker:
            break
    assert sorted(stages) == ["DEVELOPMENT", "LIVE"], f"ListFunctions lists {name!r} at {stages!r}"

    cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])
    code, message = _error(lambda: cf.describe_function(Name=name, Stage="LIVE"))
    assert code == "NoSuchFunctionExists", f"LIVE still describes after delete ({code!r})"
    assert message == missing, f"describing LIVE after delete said {message!r}, expected {missing!r}"


#: A viewer-request CloudFront Function that maps a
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
            raise RuntimeError(f"cloudfront function {name}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"cloudfront function {name}: {type(exc).__name__}: {exc}"
        ) from exc


def _test(cf, name: str, etag: str, uri: str, stage: str = "DEVELOPMENT") -> dict:
    return cf.test_function(Name=name, IfMatch=etag, Stage=stage, EventObject=_event(uri))["TestResult"]


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
