"""put-events-time-member-counts-fourteen-bytes-toward-the-size-limit-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-time-member-counts-fourteen-bytes-toward-the-size-limit-rejected"
GROUP = "put-events"
SERVICES = ["events"]

LIMIT = 1_048_576
TIME_BYTES = 14
SOURCE = "sim2real.clock"
DETAIL_TYPE = "TimedEntry"
OVER_LIMIT = "Total size of the entries in the request is over the limit."
STAMP = datetime.datetime(2026, 3, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _entry(bus: str, size: int, *, timed: bool) -> dict:
    """An entry whose Source, DetailType and Detail total ``size`` bytes, with or without Time."""
    shell = '{"body":""}'
    body = "t" * (size - len(SOURCE) - len(DETAIL_TYPE) - len(shell))
    entry = {"EventBusName": bus, "Source": SOURCE, "DetailType": DETAIL_TYPE,
             "Detail": '{"body":"' + body + '"}'}
    if timed:
        entry["Time"] = STAMP
    return entry


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutEvents to be refused, but it answered {result!r}")


def _one_id(response: dict, label: str) -> str:
    assert response["FailedEntryCount"] == 0, f"{label}: entry failed: {response['Entries']!r}"
    entries = response["Entries"]
    assert len(entries) == 1 and entries[0].get("EventId"), f"{label}: got {entries!r}"
    return entries[0]["EventId"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Time member adds 14 bytes to an entry's size: 14 bytes under 1 MiB with Time is accepted,
    13 bytes under with Time is refused whole with ValidationException, and the same entry
    without Time is accepted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-putevents.html
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-clock-bus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    fits = ev.put_events(Entries=[_entry(bus, LIMIT - TIME_BYTES, timed=True)])
    _one_id(fits, "an entry 14 bytes under 1 MiB carrying Time")

    code, message = _refusal(
        lambda: ev.put_events(Entries=[_entry(bus, LIMIT - TIME_BYTES + 1, timed=True)])
    )
    assert code == "ValidationException", f"an entry 13 bytes under 1 MiB with Time gave {code!r}"
    assert message == OVER_LIMIT, f"an entry 13 bytes under 1 MiB with Time gave {message!r}"

    untimed = ev.put_events(Entries=[_entry(bus, LIMIT - TIME_BYTES + 1, timed=False)])
    _one_id(untimed, "the same entry 13 bytes under 1 MiB without Time")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
