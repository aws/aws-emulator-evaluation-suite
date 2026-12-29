"""test-function-async-handler-awaits-on-runtime-2-and-fails-to-parse-on-runtime-1."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-async-handler-awaits-on-runtime-2-and-fails-to-parse-on-runtime-1"
GROUP = "edge-functions"
SERVICES = ["cloudfront"]

_FACTOR = 37

# The handler is async and awaits an async helper; line 2 holds the first async token.
_AWAITING_CODE = """
async function times(n) { return n * %d; }
async function handler(event) {
    var got = await times(%d);
    event.request.headers['x-awaited'] = { value: '' + got };
    return event.request;
}
""" % (_FACTOR, _FACTOR)


def _viewer_request(uri):
    return json.dumps({
        "version": "1.0", "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.24"},
        "request": {"method": "GET", "uri": uri, "querystring": {},
                    "headers": {"host": {"value": "example.com"}}, "cookies": {}},
    }).encode()


def _drop_function(cf, name):
    """DeleteFunction with the current ETag; a function already gone is done, anything else raises."""
    try:
        cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _tested(ctx, cf, runtime):
    """Create the awaiting function on ``runtime`` and run TestFunction on its DEVELOPMENT stage."""
    name = ctx.unique_name("sim2real-await-")[:64]
    made = cf.create_function(Name=name, FunctionCode=_AWAITING_CODE.encode(),
                              FunctionConfig={"Comment": "sim2real await", "Runtime": runtime})
    ctx.on_cleanup(lambda n=name: _drop_function(cf, n))
    assert made["FunctionSummary"]["FunctionConfig"]["Runtime"] == runtime, (
        f"CreateFunction stored runtime {made['FunctionSummary']['FunctionConfig']['Runtime']!r}"
    )
    return cf.test_function(Name=name, IfMatch=made["ETag"], Stage="DEVELOPMENT",
                            EventObject=_viewer_request("/await"))["TestResult"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An async handler that awaits an async helper runs on cloudfront-js-2.0 and returns the resolved
    value; the same code on cloudfront-js-1.0 is stored but its test reports a SyntaxError on async.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/async-await-syntax.html
    """
    cf = ctx.client("cloudfront")

    modern = _tested(ctx, cf, "cloudfront-js-2.0")
    assert modern["FunctionErrorMessage"] == "", (
        f"runtime 2.0 reported an error: {modern['FunctionErrorMessage']!r}"
    )
    request = json.loads(modern["FunctionOutput"])["request"]
    assert request["headers"].get("x-awaited") == {"value": str(_FACTOR * _FACTOR)}, (
        f"the awaited header was {request['headers'].get('x-awaited')!r}, expected {_FACTOR * _FACTOR}"
    )
    assert (request["uri"], request["headers"]["host"]) == ("/await", {"value": "example.com"}), (
        f"the returned request lost its fields: {request!r}"
    )

    legacy = _tested(ctx, cf, "cloudfront-js-1.0")
    assert legacy["FunctionErrorMessage"] == (
        "The CloudFront function associated with the CloudFront distribution is invalid or could "
        'not run. SyntaxError: Token "async" not supported in this version in 2'
    ), f"runtime 1.0 reported {legacy['FunctionErrorMessage']!r}"
    assert json.loads(legacy["FunctionOutput"]) == {}, (
        f"runtime 1.0 still produced output {legacy['FunctionOutput']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
