"""deduplication-id-publishes-again-after-window-elapses."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deduplication-id-publishes-again-after-window-elapses"
GROUP = "publish-deduplication"
SERVICES = ["eventbridgev2"]

_SETTLE_S = 90.0
_WINDOW_S = 300.0
_MARGIN_S = 15.0


def _bus_cleanup(ebv2, arn: str):
    """Delete the bus, waiting out a transitional state; not-found means it is already gone."""

    def undo() -> None:
        delay = 2.0
        for attempt in range(10):
            try:
                ebv2.delete_event_bus(EventBusArn=arn)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "InvalidStateException" or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)

    return undo


# timing:real-time — retention: 300 s https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-quota.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A DeduplicationId suppresses a repeat only inside the fixed 300-second window: the same id
    is deduplicated at once, and once the window has passed it publishes a new event.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-quota.html
    """
    ebv2 = ctx.client("eventbridgev2")
    bus_arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-behav-ebv2-ddw-"),
                                    ClientToken=ctx.unique_name("sim2real-ddw-tok-"))["EventBusArn"]
    ctx.on_cleanup(_bus_cleanup(ebv2, bus_arn))
    deadline = time.monotonic() + _SETTLE_S
    while (state := ebv2.describe_event_bus(EventBusArn=bus_arn)["State"]) != "ACTIVE":
        assert time.monotonic() < deadline, f"bus stayed {state!r} instead of becoming ACTIVE"
        time.sleep(2)

    dedup_id = ctx.unique_name("sim2real-ddw-id-")

    def publish(key: str, step: str) -> dict:
        answer = ebv2.put_events(EventBusArn=bus_arn, Entries=[{
            "Source": "sim2real.dedup.window", "DetailType": "window-probe",
            "Detail": json.dumps({"step": step}), "SystemMetadata": {"DeduplicationId": key}}])
        assert answer["FailedEntryCount"] == 0, f"PutEvents for {step} failed: {answer['Entries']!r}"
        return answer["Entries"][0]

    first = publish(dedup_id, "first")
    first_at = time.monotonic()
    assert first["SuccessCode"] == "PUBLISHED", f"the first use of the id answered {first!r}"

    repeat = publish(dedup_id, "repeat")
    assert repeat["SuccessCode"] == "DEDUPLICATED", f"an immediate repeat answered {repeat!r}"
    assert (repeat["EventId"], repeat["SequenceNumber"]) == (first["EventId"], first["SequenceNumber"]), (
        f"the deduplicated repeat answered {repeat!r}, expected the first event's id and sequence"
    )

    other = publish(ctx.unique_name("sim2real-ddw-other-"), "other-id")
    assert other["SuccessCode"] == "PUBLISHED", f"a different id inside the window answered {other!r}"
    assert other["EventId"] != first["EventId"], "a different id was given the first event's EventId"

    # The window is fixed at 300 seconds from the first publish; wait it out plus a margin.
    time.sleep(max(0.0, first_at + _WINDOW_S + _MARGIN_S - time.monotonic()))

    after = publish(dedup_id, "after-window")
    delay = 5.0
    for _ in range(6):
        if after["SuccessCode"] == "PUBLISHED":
            break
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
        after = publish(dedup_id, "after-window")
    assert after["SuccessCode"] == "PUBLISHED", (
        f"the id was still deduplicated after the 300-second window: {after!r}"
    )
    assert after["EventId"] not in (first["EventId"], other["EventId"]), (
        "the post-window publish reused an earlier EventId instead of minting a new event"
    )
    assert int(after["SequenceNumber"]) > int(other["SequenceNumber"]) > int(first["SequenceNumber"]), (
        f"sequence numbers {first['SequenceNumber']!r}, {other['SequenceNumber']!r}, "
        f"{after['SequenceNumber']!r} do not increase in publish order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
