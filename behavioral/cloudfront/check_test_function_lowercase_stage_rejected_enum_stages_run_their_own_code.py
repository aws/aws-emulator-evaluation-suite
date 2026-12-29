"""test-function-lowercase-stage-rejected-enum-stages-run-their-own-code."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-lowercase-stage-rejected-enum-stages-run-their-own-code"
GROUP = "functions"
SERVICES = ["cloudfront"]


def _code(marker: str) -> bytes:
    return (
        "function handler(event) {\n"
        "  var request = event.request;\n"
        f"  request.headers['x-code-generation'] = {{ value: '{marker}' }};\n"
        "  return request;\n"
        "}\n"
    ).encode()


VIEWER_REQUEST = json.dumps({
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "198.51.100.7"},
    "request": {
        "method": "GET",
        "uri": "/index.html",
        "querystring": {},
        "headers": {"host": {"value": "www.example.com"}},
        "cookies": {},
    },
}).encode()


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(Code, Message)`` of the error ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _marker(test_result) -> str:
    output = json.loads(test_result["FunctionOutput"])
    return output["request"]["headers"]["x-code-generation"]["value"]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """TestFunction refuses a Stage outside the DEVELOPMENT and LIVE enum with MalformedXML,
    while LIVE runs the published code and DEVELOPMENT runs the newer unpublished code.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-tfstage-")
    config = {"Comment": "stage selection", "Runtime": "cloudfront-js-2.0"}

    cf.create_function(Name=name, FunctionConfig=config, FunctionCode=_code("first"))
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"]),
        "NoSuchFunctionExists",
    ))
    dev_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    cf.publish_function(Name=name, IfMatch=dev_etag)
    dev_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    cf.update_function(
        Name=name, IfMatch=dev_etag, FunctionConfig=config, FunctionCode=_code("second")
    )
    live_etag = cf.describe_function(Name=name, Stage="LIVE")["ETag"]
    dev_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    for stage, etag in (("LIVE", live_etag), ("DEVELOPMENT", dev_etag)):
        assert isinstance(etag, str) and etag, f"the {stage} stage carried no ETag: {etag!r}"
    assert live_etag != dev_etag, (
        "the LIVE and DEVELOPMENT stages hold different code but share one ETag"
    )

    got = _refusal(lambda: cf.test_function(
        Name=name, IfMatch=live_etag, Stage="live", EventObject=VIEWER_REQUEST))
    assert got == (
        "MalformedXML",
        "1 validation error detected: Value 'live' at 'stage' failed to satisfy constraint: "
        "Member must satisfy enum value set: [LIVE, DEVELOPMENT]",
    ), f"a lowercase Stage was refused with {got!r}"

    live = cf.test_function(
        Name=name, IfMatch=live_etag, Stage="LIVE", EventObject=VIEWER_REQUEST)["TestResult"]
    assert _marker(live) == "first", (
        f"Stage LIVE must run the published code, its output marked {_marker(live)!r}"
    )
    assert live["FunctionSummary"]["FunctionMetadata"]["Stage"] == "LIVE", (
        f"the LIVE test reported stage {live['FunctionSummary']['FunctionMetadata']['Stage']!r}"
    )

    dev = cf.test_function(
        Name=name, IfMatch=dev_etag, Stage="DEVELOPMENT", EventObject=VIEWER_REQUEST
    )["TestResult"]
    assert _marker(dev) == "second", (
        f"Stage DEVELOPMENT must run the unpublished update, its output marked {_marker(dev)!r}"
    )

    after = (
        cf.describe_function(Name=name, Stage="LIVE")["ETag"],
        cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"],
    )
    assert after == (live_etag, dev_etag), (
        f"testing must change neither stage; ETags moved from {(live_etag, dev_etag)!r} "
        f"to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
