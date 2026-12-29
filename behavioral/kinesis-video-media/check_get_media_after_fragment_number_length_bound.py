"""get-media-after-fragment-number-length-bound."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-after-fragment-number-length-bound"
GROUP = "validation"
SERVICES = ["kinesis-video-media"]

_FRAGMENT_MAX = 128
_MEDIA_CFG = Config(connect_timeout=10, read_timeout=15, retries={"max_attempts": 1})


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A 128-digit AfterFragmentNumber passes length validation and is refused as an unknown
    fragment (InvalidArgumentException), while a 129-digit one is a length ValidationException.
    """
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-kvm-fraglen-")
    arn = kv.create_stream(StreamName=name, DataRetentionInHours=1, Tags={"sim2real": CHECK})["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a), "ResourceNotFoundException"))
    _wait_active(ctx, kv, arn)

    endpoint = kv.get_data_endpoint(StreamARN=arn, APIName="GET_MEDIA")["DataEndpoint"]
    media = ctx.client("kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint), config=_MEDIA_CFG)

    def after(number):
        return lambda: media.get_media(
            StreamARN=arn,
            StartSelector={"StartSelectorType": "FRAGMENT_NUMBER", "AfterFragmentNumber": number},
        )

    served = media.get_media(StreamARN=arn, StartSelector={"StartSelectorType": "EARLIEST"})
    served["Payload"].close()
    status = served["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"GetMedia(EARLIEST) on the stream returned {status!r}, expected 200"

    # At the length bound the value reaches the fragment-number parser, which names it.
    at_limit_value = "9" * _FRAGMENT_MAX
    parsed = _refusal(after(at_limit_value))
    assert parsed["Code"] == "InvalidArgumentException", (
        f"a {_FRAGMENT_MAX}-digit AfterFragmentNumber gave {parsed!r}, expected InvalidArgumentException"
    )
    assert parsed["Message"] == f"Invalid version :  {at_limit_value}", (
        f"fragment-number refusal message was {parsed['Message']!r}"
    )

    err = _refusal(after("9" * (_FRAGMENT_MAX + 1)))
    assert err["Code"] == "ValidationException", f"a {_FRAGMENT_MAX + 1}-digit AfterFragmentNumber gave {err!r}"
    expected = (
        "1 validation error detected: Value at 'startSelector.afterFragmentNumber' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_FRAGMENT_MAX}"
    )
    assert err["Message"] == expected, f"length refusal message was {err['Message']!r}, expected {expected!r}"


def _refusal(call):
    """The Error member of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]
    out["Payload"].close()
    raise AssertionError(f"expected a refusal, got HTTP {out['ResponseMetadata']['HTTPStatusCode']!r}")


def _wait_active(ctx, kv, arn):
    """Poll DescribeStream until the stream is ACTIVE, within the check's remaining time."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    status = None
    while time.monotonic() < deadline:
        status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"stream still {status!r} after {cap:.0f}s")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
