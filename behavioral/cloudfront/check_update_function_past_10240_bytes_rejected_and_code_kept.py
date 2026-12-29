"""update-function-past-10240-bytes-rejected-and-code-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-past-10240-bytes-rejected-and-code-kept"
GROUP = "functions"
SERVICES = ["cloudfront"]

#: The guide's fixed 10 KB function size quota, in bytes.
_LIMIT = 10240

_SMALL = b"function handler(event) { return event.request; }\n"


def _sized(size: int, marker: bytes) -> bytes:
    """A viewer-request handler tagged by ``marker``, padded to exactly ``size`` bytes."""
    head = b"function handler(event) { return event.request; }\n/* " + marker + b" "
    tail = b" */\n"
    fill = size - len(head) - len(tail)
    assert fill > 0, f"size {size} is too small for marker {marker!r}"
    return head + b"z" * fill + tail


def _refusal(fn):
    """(HTTP status, code, message) of a refused call; raises if the call succeeds instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _remove(cf, name: str) -> None:
    """Delete function ``name``, treating only NoSuchFunctionExists as already deleted."""
    try:
        tag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=tag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateFunction holds code to the same 10240-byte quota: growing a function to exactly 10240
    bytes is accepted, one byte more is refused with FunctionSizeLimitExceeded, and the refused
    update leaves the stored code and the ETag as they were.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-fnupd-")
    config = {"Comment": "sim2real update size boundary", "Runtime": "cloudfront-js-2.0"}

    first = cf.create_function(Name=name, FunctionConfig=config, FunctionCode=_SMALL)
    ctx.on_cleanup(lambda n=name: _remove(cf, n))

    at_limit = _sized(_LIMIT, b"at-limit")
    grown = cf.update_function(Name=name, IfMatch=first["ETag"], FunctionConfig=config,
                               FunctionCode=at_limit)
    grown_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    assert grown_etag != first["ETag"], "the accepted update did not change the function's ETag"
    stored = cf.get_function(Name=name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert stored == at_limit, (
        f"after the 10240-byte update the stored code is {len(stored)} bytes and differs from it"
    )
    assert grown["FunctionSummary"]["Name"] == name, (
        f"the update answered for {grown['FunctionSummary']['Name']!r}, expected {name!r}"
    )

    over = _sized(_LIMIT + 1, b"one-over")
    refused = _refusal(lambda: cf.update_function(
        Name=name, IfMatch=grown_etag, FunctionConfig=config, FunctionCode=over))
    expected = (413, "FunctionSizeLimitExceeded", "")
    assert refused == expected, f"a 10241-byte update gave {refused!r}, expected {expected!r}"

    after_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    assert after_etag == grown_etag, "the refused update changed the function's ETag"
    kept = cf.get_function(Name=name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert kept == at_limit, (
        f"after the refused update the stored code is {len(kept)} bytes, not the 10240 accepted"
    )

    # The ETag the refusal left in place still admits an update, back below the quota.
    shrunk = cf.update_function(Name=name, IfMatch=grown_etag, FunctionConfig=config,
                                FunctionCode=_SMALL)
    assert shrunk["FunctionSummary"]["Name"] == name, (
        f"the follow-up update answered for {shrunk['FunctionSummary']['Name']!r}"
    )
    final = cf.get_function(Name=name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert final == _SMALL, f"the follow-up update stored {final!r}, expected {_SMALL!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
