"""test-function-with-etag-superseded-by-update-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-with-etag-superseded-by-update-rejected"
GROUP = "edge-functions"
SERVICES = ["cloudfront"]


def _code(marker):
    return (
        "function handler(event) {\n"
        f"    event.request.headers['x-build'] = {{ value: '{marker}' }};\n"
        "    return event.request;\n"
        "}\n"
    )


def _viewer_request():
    return json.dumps({
        "version": "1.0", "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.52"},
        "request": {"method": "GET", "uri": "/build", "querystring": {},
                    "headers": {"host": {"value": "example.com"}}, "cookies": {}},
    }).encode()


def _build_seen(result):
    return json.loads(result["FunctionOutput"])["request"]["headers"].get("x-build")


def _refusal(fn):
    """(code, message) of the refused call; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _drop_function(cf, name):
    """DeleteFunction with the current ETag; a function already gone is done, anything else raises."""
    try:
        cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once UpdateFunction replaces the code, TestFunction with the ETag from before the update is
    refused with PreconditionFailed, and the ETag the update returned tests the new code.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_TestFunction.html
    """
    cf = ctx.client("cloudfront")
    event = _viewer_request()
    name = ctx.unique_name("sim2real-etagtest-")[:64]
    config = {"Comment": "sim2real superseded etag", "Runtime": "cloudfront-js-2.0"}
    made = cf.create_function(Name=name, FunctionConfig=config, FunctionCode=_code("first").encode())
    ctx.on_cleanup(lambda n=name: _drop_function(cf, n))
    first_etag = made["ETag"]

    first = cf.test_function(Name=name, IfMatch=first_etag, Stage="DEVELOPMENT", EventObject=event)["TestResult"]
    assert _build_seen(first) == {"value": "first"}, f"the first build tested as {_build_seen(first)!r}"

    updated = cf.update_function(Name=name, IfMatch=first_etag, FunctionConfig=config,
                                 FunctionCode=_code("second").encode())
    second_etag = updated["ETag"]
    assert second_etag and second_etag != first_etag, "UpdateFunction did not return a new ETag"

    refused = _refusal(lambda: cf.test_function(Name=name, IfMatch=first_etag, Stage="DEVELOPMENT",
                                                EventObject=event))
    assert refused == (
        "PreconditionFailed",
        "The request failed because it didn't meet the preconditions in one or more request-header fields.",
    ), f"testing with the superseded ETag answered {refused!r}"

    current = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    assert current == second_etag, "DescribeFunction does not report the ETag UpdateFunction returned"
    second = cf.test_function(Name=name, IfMatch=second_etag, Stage="DEVELOPMENT", EventObject=event)["TestResult"]
    assert _build_seen(second) == {"value": "second"}, (
        f"with the current ETag the test ran build {_build_seen(second)!r}, expected the updated one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
