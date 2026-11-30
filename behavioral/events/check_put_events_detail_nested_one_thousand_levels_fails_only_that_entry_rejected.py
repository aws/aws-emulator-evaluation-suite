"""put-events-detail-nested-one-thousand-levels-fails-only-that-entry-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "put-events-detail-nested-one-thousand-levels-fails-only-that-entry-rejected"
GROUP = "put-events"
SERVICES = ["events"]

SOURCE = "sim2real.depth"
DETAIL_TYPE = "NestedEntry"


def _nested(objects: int) -> str:
    """A JSON document of ``objects`` nested objects around a scalar leaf."""
    return '{"n":' * objects + '"leaf"' + "}" * objects


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutEvents processes Detail nested up to 1000 levels: in one batch, 999 nested objects
    around a leaf are accepted and 1000 fail only that entry with MalformedDetail,
    the results keeping request order.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEvents.html
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-depth-bus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    def entry(objects: int) -> dict:
        return {"EventBusName": bus, "Source": SOURCE, "DetailType": DETAIL_TYPE,
                "Detail": _nested(objects)}

    batch = ev.put_events(Entries=[entry(999), entry(1000), entry(998)])
    results = batch["Entries"]
    assert batch["FailedEntryCount"] == 1, (
        f"expected exactly one failed entry, got {batch['FailedEntryCount']!r}: {results!r}"
    )
    assert len(results) == 3, f"expected one result per entry, got {results!r}"

    deep = results[1]
    assert "EventId" not in deep, f"the 1000-level entry was given an event id: {deep!r}"
    assert deep.get("ErrorCode") == "MalformedDetail", f"the 1000-level entry gave {deep!r}"
    assert deep.get("ErrorMessage") == "Detail is malformed.", f"the 1000-level entry gave {deep!r}"

    for position in (0, 2):
        ok = results[position]
        assert ok.get("EventId") and "ErrorCode" not in ok, (
            f"the entry at position {position}, under the depth limit, was not accepted: {ok!r}"
        )
    assert results[0]["EventId"] != results[2]["EventId"], (
        f"accepted entries share an id: {results!r}"
    )

    alone = ev.put_events(Entries=[entry(999)])
    assert alone["FailedEntryCount"] == 0 and alone["Entries"][0].get("EventId"), (
        f"999 nested objects sent alone were not accepted: {alone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
