"""cf-function-size-over-documented-quota-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cf-function-size-over-documented-quota-rejected"
GROUP = "functions"
SERVICES = ["cloudfront"]

#: CloudFront Functions' per-function size quota is 10 KB and is documented as not adjustable, so
#: it is a fixed contract value rather than account posture.
_DOCUMENTED_QUOTA_BYTES = 10 * 1024


def _handler_of_size(total_bytes: int) -> bytes:
    """A syntactically valid handler padded with a line comment to exactly ``total_bytes``."""
    head = b"function handler(event) {\n// "
    tail = b"\nreturn event.request;\n}\n"
    pad_len = total_bytes - len(head) - len(tail)
    assert pad_len > 0, f"total_bytes {total_bytes} too small for the fixed head/tail"
    return head + b"x" * pad_len + tail


def _error(fn):
    """Run a call AWS refuses; return its (code, message). Raise if the call unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected the call to be refused, but it succeeded with {result!r}")


def _force_delete_function(cf, name: str) -> None:
    try:
        etag = cf.describe_function(Name=name)["ETag"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchFunctionExists":
            return
        raise
    cf.delete_function(Name=name, IfMatch=etag)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction enforces the documented 10 KB per-function size quota itself, not botocore's
    40960-byte modeled maximum: code just under 10 KB is accepted, and the same code padded past
    10 KB (still under the model's own maximum) is rejected with FunctionSizeLimitExceeded.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")

    # POSITIVE CONTROL -- the legal neighbour: just under the documented quota is accepted.
    ok_name = ctx.unique_name("sim2real-behav-cffnsize-ok-")
    ok_code = _handler_of_size(_DOCUMENTED_QUOTA_BYTES - 1)
    created = cf.create_function(
        Name=ok_name,
        FunctionConfig={"Comment": "sim2real just under the function size quota", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=ok_code,
    )
    ctx.on_cleanup(lambda: _force_delete_function(cf, ok_name))
    assert created["FunctionSummary"]["Name"] == ok_name, created["FunctionSummary"]

    # NEGATIVE -- double the documented quota, still far under botocore's own 40960-byte modeled
    # maximum for FunctionCode, so the request reaches CloudFront rather than failing client-side.
    over_name = ctx.unique_name("sim2real-behav-cffnsize-over-")
    over_code = _handler_of_size(2 * _DOCUMENTED_QUOTA_BYTES)
    code, msg = _error(lambda: cf.create_function(
        Name=over_name,
        FunctionConfig={"Comment": "sim2real over the function size quota", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=over_code,
    ))
    assert code == "FunctionSizeLimitExceeded", (
        f"a function twice the documented 10 KB quota must be rejected with FunctionSizeLimitExceeded; "
        f"got {code!r}: {msg!r}"
    )
    assert msg == "", f"expected an empty message, got {msg!r}"

    # Effect absent: the rejected function was never created.
    rejected_code, rejected_msg = _error(lambda: cf.describe_function(Name=over_name))
    assert rejected_code == "NoSuchFunctionExists", (
        f"a function rejected for size must not exist afterwards; describe returned "
        f"{rejected_code!r}: {rejected_msg!r}"
    )

    # The under-quota function from the positive control is unaffected by the rejection.
    still_there = cf.describe_function(Name=ok_name)["FunctionSummary"]
    assert still_there["Name"] == ok_name, still_there


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
