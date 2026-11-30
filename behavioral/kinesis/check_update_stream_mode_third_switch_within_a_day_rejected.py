"""update-stream-mode-third-switch-within-a-day-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stream-mode-third-switch-within-a-day-rejected"
GROUP = "capacity-mode"
SERVICES = ['kinesis']

@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stream switches capacity mode twice within 24 hours, then a third switch is refused with
    LimitExceededException and the stream keeps the mode it had.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/how-do-i-size-a-stream.html
    """
    kin = ctx.client("kinesis")
    stream = _stream(ctx)

    def switch(mode):
        kin.update_stream_mode(StreamARN=stream["arn"], StreamModeDetails={"StreamMode": mode})
        _poll(lambda: kin.describe_stream_summary(StreamName=stream["name"])["StreamDescriptionSummary"],
              lambda s: s["StreamStatus"] == "ACTIVE" and s["StreamModeDetails"]["StreamMode"] == mode,
              timeout_s=600, interval_s=5, what=f"stream ACTIVE in {mode}")

    switch("ON_DEMAND")
    switch("PROVISIONED")
    _REFUSED_THIRD_SWITCH = ("LimitExceededException",
        f"Rate exceeded for stream {stream['name']} under account {ctx.account}.")
    expect_error(lambda: kin.update_stream_mode(
        StreamARN=stream["arn"], StreamModeDetails={"StreamMode": "ON_DEMAND"}), *_REFUSED_THIRD_SWITCH)
    mode = kin.describe_stream_summary(StreamName=stream["name"])["StreamDescriptionSummary"]["StreamModeDetails"]["StreamMode"]
    assert mode == "PROVISIONED", f"the refused switch left the stream in {mode!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, done, *, timeout_s, interval_s, what):
    """``probe()`` until ``done(result)``; raises naming ``what`` and the last result on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s waiting until {what}; last={last!r}")
        time.sleep(interval_s)


def expect_error(fn, code, message):
    """Asserts ``fn()`` raises exactly ``(code, message)``; an unexpected success is a failure."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err.get("Code"), err.get("Message")) == (code, message), (
            f"expected ({code!r}, {message!r}), got ({err.get('Code')!r}, {err.get('Message')!r})")
        return
    raise AssertionError(f"expected the call to be refused with {code!r}, but it succeeded: {result!r}")


def _stream(ctx, shards=1) -> dict:
    """A provisioned stream of ours with ``shards`` shards, ACTIVE, its delete registered."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-ks-")
    kin.create_stream(StreamName=name, ShardCount=shards,
                      StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=name,
                                                       EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    return {"name": name, "arn": desc["StreamARN"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
