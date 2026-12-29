"""get-media-stream-name-length-bound."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-stream-name-length-bound"
GROUP = "validation"
SERVICES = ["kinesis-video-media"]

_NAME_MAX = 256
_MEDIA_CFG = Config(connect_timeout=10, read_timeout=15, retries={"max_attempts": 1})


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMedia serves a stream whose StreamName is exactly 256 characters, and refuses the same
    name with one more character with a length ValidationException before any stream lookup.
    """
    kv = ctx.client("kinesisvideo")
    base = ctx.unique_name("sim2real-kvm-namelen-")
    name = base + "n" * (_NAME_MAX - len(base))
    arn = kv.create_stream(StreamName=name, DataRetentionInHours=1, Tags={"sim2real": CHECK})["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a), "ResourceNotFoundException"))
    _wait_active(ctx, kv, arn)
    assert len(name) == _NAME_MAX, f"built a name of {len(name)} characters, expected {_NAME_MAX}"

    endpoint = kv.get_data_endpoint(StreamARN=arn, APIName="GET_MEDIA")["DataEndpoint"]
    media = ctx.client("kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint), config=_MEDIA_CFG)

    at_limit = media.get_media(StreamName=name, StartSelector={"StartSelectorType": "NOW"})
    at_limit["Payload"].close()
    status = at_limit["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"GetMedia with a {_NAME_MAX}-character StreamName returned {status!r}, expected 200"

    too_long = name + "x"
    err = _refusal(lambda: media.get_media(StreamName=too_long, StartSelector={"StartSelectorType": "NOW"}))
    assert err["Code"] == "ValidationException", f"a {len(too_long)}-character StreamName gave {err!r}"
    expected = (
        "1 validation error detected: Value at 'streamName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_NAME_MAX}"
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
