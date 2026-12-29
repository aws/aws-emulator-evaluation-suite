"""get-media-stream-arn-length-bound."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-stream-arn-length-bound"
GROUP = "validation"
SERVICES = ["kinesis-video-media"]

_ARN_MAX = 1024
_MEDIA_CFG = Config(connect_timeout=10, read_timeout=15, retries={"max_attempts": 1})


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A well-formed 1024-character StreamARN passes validation and is looked up (not found), while
    the same ARN one character longer is refused with a length ValidationException.
    """
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-kvm-arnlen-")
    arn = kv.create_stream(StreamName=name, DataRetentionInHours=1, Tags={"sim2real": CHECK})["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a), "ResourceNotFoundException"))
    _wait_active(ctx, kv, arn)

    endpoint = kv.get_data_endpoint(StreamARN=arn, APIName="GET_MEDIA")["DataEndpoint"]
    media = ctx.client("kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint), config=_MEDIA_CFG)

    served = media.get_media(StreamARN=arn, StartSelector={"StartSelectorType": "NOW"})
    served["Payload"].close()
    status = served["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"GetMedia by the stream's own ARN returned {status!r}, expected 200"

    # Same partition, Region, account and creation suffix as the real ARN; a stream name never created.
    head, creation = arn.rsplit("/", 1)
    prefix = head[: -len(name)]
    filler = _ARN_MAX - len(prefix) - len(name) - len("-absent") - 1 - len(creation)
    at_limit = f"{prefix}{name}-absent{'z' * filler}/{creation}"
    assert len(at_limit) == _ARN_MAX, f"built an ARN of {len(at_limit)} characters, expected {_ARN_MAX}"

    looked_up = _refusal(lambda: media.get_media(StreamARN=at_limit, StartSelector={"StartSelectorType": "NOW"}))
    assert looked_up["Code"] == "ResourceNotFoundException", (
        f"a {_ARN_MAX}-character ARN naming no stream gave {looked_up!r}, expected ResourceNotFoundException"
    )
    assert looked_up["Message"] == "The requested stream is not found or not active.", (
        f"not-found message was {looked_up['Message']!r}"
    )

    too_long = f"{prefix}{name}-absent{'z' * (filler + 1)}/{creation}"
    err = _refusal(lambda: media.get_media(StreamARN=too_long, StartSelector={"StartSelectorType": "NOW"}))
    assert err["Code"] == "ValidationException", f"a {len(too_long)}-character StreamARN gave {err!r}"
    expected = (
        "1 validation error detected: Value at 'streamARN' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_ARN_MAX}"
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
