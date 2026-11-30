"""put-events-size-limit-counts-utf8-bytes-not-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-size-limit-counts-utf8-bytes-not-characters-rejected"
GROUP = "put-events"
SERVICES = ["events"]

LIMIT = 1_048_576
SOURCE = "sim2real.encoding"
DETAIL_TYPE = "Utf8Entry"
TWO_BYTE = "é"  # one character, two bytes in UTF-8
OVER_LIMIT = "Total size of the entries in the request is over the limit."


def _entry(bus: str, accented: int, plain: int) -> dict:
    """An entry whose Detail text is ``accented`` two-byte characters then ``plain`` ASCII."""
    detail = '{"text":"' + TWO_BYTE * accented + "e" * plain + '"}'
    return {"EventBusName": bus, "Source": SOURCE, "DetailType": DETAIL_TYPE, "Detail": detail}


def _size(entry: dict) -> tuple[int, int]:
    """(characters, UTF-8 bytes) over Source, DetailType and Detail."""
    text = entry["Source"] + entry["DetailType"] + entry["Detail"]
    return len(text), len(text.encode("utf-8"))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutEvents to be refused, but it answered {result!r}")


def _accepted(response: dict, label: str) -> None:
    entries = response["Entries"]
    assert response["FailedEntryCount"] == 0 and len(entries) == 1 and entries[0].get("EventId"), (
        f"{label} was not accepted: {response!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The 1 MiB PutEvents limit counts UTF-8 bytes: an entry of 1 MiB characters with one
    two-byte character is refused, while the all-ASCII form and the form one character
    shorter are accepted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-putevents.html
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-encoding-bus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    frame = len(SOURCE) + len(DETAIL_TYPE) + len('{"text":""}')
    room = LIMIT - frame

    ascii_entry = _entry(bus, 0, room)
    assert _size(ascii_entry) == (LIMIT, LIMIT), f"ASCII entry sized {_size(ascii_entry)!r}"
    _accepted(ev.put_events(Entries=[ascii_entry]), "an all-ASCII entry of exactly 1 MiB")

    accented_entry = _entry(bus, 1, room - 1)
    assert _size(accented_entry) == (LIMIT, LIMIT + 1), (
        f"accented entry sized {_size(accented_entry)!r}"
    )
    code, message = _refusal(lambda: ev.put_events(Entries=[accented_entry]))
    assert code == "ValidationException", f"1 MiB characters but 1 MiB + 1 bytes gave {code!r}"
    assert message == OVER_LIMIT, f"1 MiB characters but 1 MiB + 1 bytes gave {message!r}"

    trimmed_entry = _entry(bus, 1, room - 2)
    assert _size(trimmed_entry) == (LIMIT - 1, LIMIT), (
        f"trimmed entry sized {_size(trimmed_entry)!r}"
    )
    trimmed = ev.put_events(Entries=[trimmed_entry])
    _accepted(trimmed, "the accented entry trimmed to 1 MiB of bytes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
