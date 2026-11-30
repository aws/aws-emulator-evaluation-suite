"""get-dash-streaming-session-url-window-over-24-hours-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-dash-streaming-session-url-window-over-24-hours-rejected"
GROUP = "validation"
SERVICES = ["kinesis-video-archived-media"]

_DAY = timedelta(hours=24)
_EMPTY_WINDOW = ("ResourceNotFoundException", "No fragments found in the stream for the streaming request.")
_WINDOW_TOO_WIDE = ("InvalidArgumentException", "EndTimestamp must be within 24 hours of StartTimestamp.")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"request was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *absent_codes):
    def runner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return runner


def _until_active(kv, name, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = kv.describe_stream(StreamName=name)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {status!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ON_DEMAND DASH session whose EndTimestamp is one second past 24 hours after its
    StartTimestamp is refused with InvalidArgumentException, while an exactly-24-hour window is
    accepted and reaches the fragment lookup of the same empty stream.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_DASHTimestampRange.html
    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetDASHStreamingSessionURL.html
    """
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-dashwin-")
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264",
        Tags={"sim2real": CHECK},
    )["StreamARN"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: kv.delete_stream(StreamARN=a), "ResourceNotFoundException"))
    _until_active(kv, name)

    endpoint = kv.get_data_endpoint(
        StreamName=name, APIName="GET_DASH_STREAMING_SESSION_URL"
    )["DataEndpoint"]
    reader = ctx.client("kinesis-video-archived-media", endpoint_url=ctx.endpoint_url(endpoint))

    # Producer timestamps carry no "must be in the past" rule, so the window is fixed relative
    # to a whole second and only its width varies.
    start = datetime.now(timezone.utc).replace(microsecond=0) - 2 * _DAY

    def session(end):
        return reader.get_dash_streaming_session_url(
            StreamName=name,
            PlaybackMode="ON_DEMAND",
            DASHFragmentSelector={
                "FragmentSelectorType": "PRODUCER_TIMESTAMP",
                "TimestampRange": {"StartTimestamp": start, "EndTimestamp": end},
            },
        )

    at_limit = _refusal(lambda: session(start + _DAY))
    assert at_limit == _EMPTY_WINDOW, (
        f"a 24-hour window should pass validation and find no fragments: expected "
        f"{_EMPTY_WINDOW!r}, got {at_limit!r}"
    )

    over_limit = _refusal(lambda: session(start + _DAY + timedelta(seconds=1)))
    assert over_limit == _WINDOW_TOO_WIDE, (
        f"a window of 24 hours and 1 second: expected {_WINDOW_TOO_WIDE!r}, got {over_limit!r}"
    )

    again = _refusal(lambda: session(start + _DAY))
    assert again == _EMPTY_WINDOW, (
        f"after the refusal the 24-hour window should still reach the fragment lookup: expected "
        f"{_EMPTY_WINDOW!r}, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
