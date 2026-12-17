"""test-function-network-call-throws-type-error."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-network-call-throws-type-error"
GROUP = "function-test"
SERVICES = ["cloudfront"]

_OUTCOME_HEADER = "x-network-outcome"

#: Catches the refused network call and reports its error on a request header.
_CAUGHT_CODE = """import cf from 'cloudfront';

async function handler(event) {
    const request = event.request;
    try {
        await cf.fetch('/status', { originId: 'primary' });
        request.headers['%s'] = { value: 'call-completed' };
    } catch (e) {
        request.headers['%s'] = { value: e.name + '|' + e.message };
    }
    return request;
}
""" % (_OUTCOME_HEADER, _OUTCOME_HEADER)

#: Lets the same refused network call escape the handler.
_UNCAUGHT_CODE = """import cf from 'cloudfront';

async function handler(event) {
    const request = event.request;
    await cf.fetch('/status', { originId: 'primary' });
    request.headers['%s'] = { value: 'call-completed' };
    return request;
}
""" % _OUTCOME_HEADER

_EVENT = {
    "version": "1.0",
    "context": {"eventType": "viewer-request"},
    "viewer": {"ip": "198.51.100.24"},
    "request": {
        "method": "GET",
        "uri": "/catalog/item.html",
        "querystring": {},
        "headers": {"host": {"value": "www.example.com"}},
        "cookies": {},
    },
}


def _drop_function(cf, name: str) -> None:
    """Delete the function by its current ETag; only NoSuchFunctionExists means it is gone."""
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _make_function(ctx, cf, code: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-netcall-")
    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "network call under test", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=code.encode(),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(lambda n=name: _drop_function(cf, n))
    summary = created["FunctionSummary"]
    assert summary["Name"] == name, f"CreateFunction answered for {summary['Name']!r}, sent {name!r}"
    assert summary["FunctionMetadata"]["Stage"] == "DEVELOPMENT", (
        f"a new function sits in stage {summary['FunctionMetadata']['Stage']!r}, expected DEVELOPMENT"
    )
    return name, created["ETag"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Under TestFunction cf.fetch() throws a TypeError naming the test invocation: a function that
    catches it still returns its request, and one that does not fails with that error.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/helper-functions-network-calls.html
    """
    cf = ctx.client("cloudfront")
    event = json.dumps(_EVENT).encode()
    expected_error = 'TypeError|"cloudfront.fetch" is not available in test invocations'

    caught, caught_etag = _make_function(ctx, cf, _CAUGHT_CODE)
    result = cf.test_function(Name=caught, IfMatch=caught_etag, Stage="DEVELOPMENT",
                              EventObject=event)["TestResult"]
    assert result.get("FunctionErrorMessage", "") == "", (
        f"the function that catches the refused call still failed: {result.get('FunctionErrorMessage')!r}"
    )
    output = json.loads(result["FunctionOutput"])
    request = output["request"]
    assert request["uri"] == _EVENT["request"]["uri"], (
        f"the caught function returned uri {request['uri']!r}, expected {_EVENT['request']['uri']!r}"
    )
    outcome = request["headers"].get(_OUTCOME_HEADER)
    assert outcome == {"value": expected_error}, (
        f"header {_OUTCOME_HEADER} reads {outcome!r}, expected the TypeError {expected_error!r}"
    )

    uncaught, uncaught_etag = _make_function(ctx, cf, _UNCAUGHT_CODE)
    failed = cf.test_function(Name=uncaught, IfMatch=uncaught_etag, Stage="DEVELOPMENT",
                              EventObject=event)["TestResult"]
    message = failed.get("FunctionErrorMessage", "")
    assert message == (
        "The CloudFront function associated with the CloudFront distribution is invalid or could "
        'not run. TypeError: "cloudfront.fetch" is not available in test invocations'
    ), (
        f"the uncaught network call left FunctionErrorMessage {message!r}"
    )
    failed_output = json.loads(failed["FunctionOutput"])
    assert failed_output == {}, (
        f"a function that threw still returned an event object: {failed_output!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
