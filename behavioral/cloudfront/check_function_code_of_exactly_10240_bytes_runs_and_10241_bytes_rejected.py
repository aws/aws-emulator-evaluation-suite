"""function-code-of-exactly-10240-bytes-runs-and-10241-bytes-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-code-of-exactly-10240-bytes-runs-and-10241-bytes-rejected"
GROUP = "functions"
SERVICES = ["cloudfront"]

#: The guide's fixed per-function size quota, 10 KB, counted in bytes of function code.
_LIMIT = 10 * 1024

_BODY = (
    b"function handler(event) {\n"
    b"  var req = event.request;\n"
    b"  req.headers['x-reversed-uri'] = {value: req.uri.split('').reverse().join('')};\n"
    b"  return req;\n"
    b"}\n"
    b"//"
)

_URI = "/limit/probe-7f3"


def _code(size: int) -> bytes:
    """The handler above, padded with a trailing line comment to exactly ``size`` bytes."""
    pad = size - len(_BODY)
    assert pad > 0, f"size {size} leaves no room for the handler body of {len(_BODY)} bytes"
    return _BODY + b"p" * pad


def _refusal(fn):
    """(HTTP status, code, message) of a call CloudFront refuses; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            err["Code"],
            err.get("Message", ""),
        )
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_function(cf, name: str) -> None:
    """Delete function ``name``; only NoSuchFunctionExists means it is already gone."""
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Function code of exactly 10 KB (10240 bytes) is accepted, stored byte for byte and runs,
    while one byte more is refused with FunctionSizeLimitExceeded and no function is created.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    config = {"Comment": "sim2real size boundary", "Runtime": "cloudfront-js-2.0"}

    at_name = ctx.unique_name("sim2real-fnat-")
    at_code = _code(_LIMIT)
    assert len(at_code) == _LIMIT, f"built {len(at_code)} bytes, expected {_LIMIT}"
    created = cf.create_function(Name=at_name, FunctionConfig=config, FunctionCode=at_code)
    ctx.on_cleanup(lambda n=at_name: _delete_function(cf, n))
    assert created["FunctionSummary"]["Name"] == at_name, (
        f"created function is named {created['FunctionSummary']['Name']!r}, expected {at_name!r}"
    )

    stored = cf.get_function(Name=at_name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert stored == at_code, (
        f"stored code is {len(stored)} bytes and differs from the {len(at_code)} bytes sent"
    )

    event = json.dumps({
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.20"},
        "request": {"method": "GET", "uri": _URI, "querystring": {}, "headers": {}, "cookies": {}},
    }).encode()
    result = cf.test_function(Name=at_name, IfMatch=created["ETag"], Stage="DEVELOPMENT",
                              EventObject=event)["TestResult"]
    error = result.get("FunctionErrorMessage")
    assert not error, f"the 10240-byte function failed to run: {error!r}"
    headers = json.loads(result["FunctionOutput"])["request"]["headers"]
    want = _URI[::-1]
    got = headers.get("x-reversed-uri", {}).get("value")
    assert got == want, f"x-reversed-uri was {got!r}, expected {want!r}; headers {headers!r}"

    over_name = ctx.unique_name("sim2real-fnover-")
    over_code = _code(_LIMIT + 1)
    assert len(over_code) == _LIMIT + 1, f"built {len(over_code)} bytes, expected {_LIMIT + 1}"
    # Registered before the call: if it is wrongly accepted, the function still gets deleted.
    ctx.on_cleanup(lambda n=over_name: _delete_function(cf, n))
    refused = _refusal(lambda: cf.create_function(
        Name=over_name, FunctionConfig=config, FunctionCode=over_code))
    expected = (413, "FunctionSizeLimitExceeded", "")
    assert refused == expected, f"a 10241-byte function gave {refused!r}, expected {expected!r}"

    absent = _refusal(lambda: cf.describe_function(Name=over_name))
    expected_absent = (404, "NoSuchFunctionExists", "The specified function does not exist.")
    assert absent == expected_absent, (
        f"describing the refused function gave {absent!r}, expected {expected_absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
