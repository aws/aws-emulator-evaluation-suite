"""test-function-event-object-size-limit-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-function-event-object-size-limit-rejected"
GROUP = "limits"
SERVICES = ["cloudfront"]

_LIMIT = 40960
_FILLER = 1000

# Measures the filler header and drops it: the output proves the event content reached the code.
_CODE = """function handler(event) {
    var req = event.request;
    var pad = req.headers['x-filler'] ? req.headers['x-filler'].value : '';
    delete req.headers['x-filler'];
    req.headers['x-filler-length'] = { value: String(pad.length) };
    return req;
}
"""


def _event(total_bytes: int) -> bytes:
    """A viewer-request event of exactly ``total_bytes`` bytes: a fixed header, then JSON spaces."""
    doc = {
        "version": "1.0",
        "context": {"eventType": "viewer-request"},
        "viewer": {"ip": "198.51.100.24"},
        "request": {
            "method": "GET",
            "uri": "/sized/object.txt",
            "querystring": {},
            "headers": {"x-filler": {"value": "z" * _FILLER}},
            "cookies": {},
        },
    }
    compact = json.dumps(doc, separators=(",", ":")).encode()
    body = compact[:-1] + b" " * (total_bytes - len(compact)) + b"}"
    assert len(body) == total_bytes, f"built a {len(body)}-byte event, wanted {total_bytes}"
    json.loads(body)
    return body


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """TestFunction runs a function on an event object of exactly 40960 bytes and refuses one of
    40961 bytes with MalformedXML, so the documented EventObject maximum is the enforced one.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_TestFunction.html
    """
    cf = ctx.client("cloudfront")
    # A server-side failure is a result, not something to retry.
    tester = ctx.client("cloudfront", config=Config(retries={"total_max_attempts": 1}))
    name = ctx.unique_name("sim2real-behav-cff-size-")

    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "sim2real event size bound", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_CODE.encode(),
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: cf.delete_function(
                Name=n, IfMatch=cf.describe_function(Name=n)["ETag"]
            ),
            "NoSuchFunctionExists",
        )
    )
    etag = created["ETag"]

    at_limit = _event(_LIMIT)
    result = tester.test_function(Name=name, IfMatch=etag, EventObject=at_limit)["TestResult"]
    error = result.get("FunctionErrorMessage")
    assert not error, f"the {_LIMIT}-byte event made the function fail: {error!r}"
    output = json.loads(result["FunctionOutput"])
    headers = output["request"]["headers"]
    assert "x-filler" not in headers, f"the function's delete did not apply: {sorted(headers)!r}"
    seen = headers.get("x-filler-length", {}).get("value")
    assert seen == str(_FILLER), (
        f"the function saw a {seen!r}-character filler header, the event carried {_FILLER}"
    )
    assert output["request"]["uri"] == "/sized/object.txt", (
        f"the function returned uri {output['request']['uri']!r}"
    )

    over = _event(_LIMIT + 1)
    code, message = _refusal(
        lambda: tester.test_function(Name=name, IfMatch=etag, EventObject=over)
    )
    assert code == "MalformedXML", f"a {_LIMIT + 1}-byte event was refused with {code!r}"
    expected = (
        "1 validation error detected: Value at 'eventObject' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )
    assert message == expected, f"the over-limit refusal said {message!r}"

    # The refused test leaves the function's version as it was.
    after = cf.describe_function(Name=name)["ETag"]
    assert after == etag, f"the function's ETag moved from {etag!r} to {after!r} after a refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
