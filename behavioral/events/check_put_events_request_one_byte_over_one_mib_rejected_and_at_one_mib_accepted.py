"""put-events-request-one-byte-over-one-mib-rejected-and-at-one-mib-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-request-one-byte-over-one-mib-rejected-and-at-one-mib-accepted"
GROUP = "put-events"
SERVICES = ["events"]

LIMIT = 1_048_576
SOURCE = "sim2real.sizing"
DETAIL_TYPE = "SizeBoundary"
OVER_LIMIT = "Total size of the entries in the request is over the limit."


def _sized(bus: str, size: int) -> dict:
    """An entry whose Source + DetailType + Detail come to exactly ``size`` UTF-8 bytes."""
    shell = '{"fill":""}'
    fill = size - len(SOURCE) - len(DETAIL_TYPE) - len(shell)
    detail = '{"fill":"' + "a" * fill + '"}'
    return {"EventBusName": bus, "Source": SOURCE, "DetailType": DETAIL_TYPE, "Detail": detail}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutEvents to be refused, but it answered {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Two entries summing to exactly 1 MiB are both accepted; one byte more is refused with
    ValidationException and its over-the-limit message; the original pair is accepted again.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-putevents.html
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-sizing-bus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    half = LIMIT // 2
    at_limit = [_sized(bus, half), _sized(bus, half)]
    accepted = ev.put_events(Entries=at_limit)
    assert accepted["FailedEntryCount"] == 0, (
        f"a request at 1 MiB had failures: {accepted['Entries']!r}"
    )
    ids = [e.get("EventId") for e in accepted["Entries"]]
    assert len(ids) == 2 and all(ids) and ids[0] != ids[1], (
        f"expected two distinct event ids for the two entries at 1 MiB, got {accepted['Entries']!r}"
    )

    over = [_sized(bus, half), _sized(bus, half + 1)]
    code, message = _refusal(lambda: ev.put_events(Entries=over))
    assert code == "ValidationException", f"a request one byte over 1 MiB gave code {code!r}"
    assert message == OVER_LIMIT, f"a request one byte over 1 MiB gave message {message!r}"

    again = ev.put_events(Entries=at_limit)
    assert again["FailedEntryCount"] == 0 and len(again["Entries"]) == 2, (
        f"the 1 MiB request was not accepted again after the refusal: {again!r}"
    )
    assert all(e.get("EventId") for e in again["Entries"]), (
        f"the repeated 1 MiB request returned an entry without an event id: {again['Entries']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
