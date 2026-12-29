"""list-discoverers-item-agrees-with-describe."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-discoverers-item-agrees-with-describe"
GROUP = "relation"
SERVICES = ["schemas"]

_FIELDS = ("CrossAccount", "DiscovererArn", "DiscovererId", "SourceArn", "State", "Tags")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(schemas, bus_arn: str, discoverer_id: str):
    """The summary ListDiscoverers gives for ``discoverer_id``, following every page, or None."""
    token = None
    while True:
        kwargs = {"SourceArnPrefix": bus_arn}
        if token:
            kwargs["NextToken"] = token
        page = schemas.list_discoverers(**kwargs)
        for item in page.get("Discoverers", []):
            if item.get("DiscovererId") == discoverer_id:
                return item
        token = page.get("NextToken")
        if not token:
            return None


def _agreeing(ctx, schemas, bus_arn: str, discoverer_id: str, want_state: str):
    """Poll until the list item and DescribeDiscoverer agree and show ``want_state``."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        item = _listed(schemas, bus_arn, discoverer_id)
        described = schemas.describe_discoverer(DiscovererId=discoverer_id)
        if item is not None and item.get("State") == want_state == described.get("State"):
            if all(item.get(f) == described.get(f) for f in _FIELDS):
                return item, described
        if time.monotonic() > deadline:
            return item, described
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A discoverer's ListDiscoverers summary and its DescribeDiscoverer output carry the same
    CrossAccount, ARN, id, SourceArn, State and Tags, before and after the discoverer is stopped.
    """
    events = ctx.client("events")
    schemas = ctx.client("schemas")
    labels = {"sim2real": CHECK, "team": "inventory"}

    bus_name = ctx.unique_name("sim2real-ldisc-bus-")
    bus_arn = events.create_event_bus(
        Name=bus_name, Tags=[{"Key": k, "Value": v} for k, v in labels.items()]
    )["EventBusArn"]
    ctx.on_cleanup(
        _teardown(lambda n=bus_name: events.delete_event_bus(Name=n), "ResourceNotFoundException")
    )
    scope = rf"{re.escape(ctx.region)}:{ctx.account}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:events:{scope}:event-bus/{re.escape(bus_name)}", bus_arn), (
        f"CreateEventBus returned ARN {bus_arn!r}, not the event-bus form"
    )

    made = schemas.create_discoverer(
        SourceArn=bus_arn, Description="inventory bus discovery", CrossAccount=False, Tags=labels
    )
    disc_id = made["DiscovererId"]
    ctx.on_cleanup(
        _teardown(lambda d=disc_id: schemas.delete_discoverer(DiscovererId=d), "NotFoundException")
    )
    assert re.fullmatch(r"[A-Za-z0-9._-]+", disc_id), f"CreateDiscoverer returned id {disc_id!r}"
    disc_form = rf"arn:aws[a-z-]*:schemas:{scope}:discoverer/{re.escape(disc_id)}"
    assert re.fullmatch(disc_form, made["DiscovererArn"]), (
        f"CreateDiscoverer returned ARN {made['DiscovererArn']!r}, not discoverer/{disc_id}"
    )

    item, described = _agreeing(ctx, schemas, bus_arn, disc_id, "STARTED")
    assert item is not None, "ListDiscoverers filtered by the bus ARN never listed the new discoverer"
    assert item.get("State") == "STARTED" and described.get("State") == "STARTED", (
        f"a new discoverer lists State {item.get('State')!r} "
        f"and DescribeDiscoverer shows {described.get('State')!r}, not STARTED"
    )
    for field in _FIELDS:
        assert item.get(field) == described.get(field), (
            f"{field}: ListDiscoverers gave {item.get(field)!r}, "
            f"DescribeDiscoverer gave {described.get(field)!r}"
        )
    assert item["SourceArn"] == bus_arn, f"listed SourceArn {item['SourceArn']!r} is not the bus"
    assert item["CrossAccount"] is False, f"listed CrossAccount {item['CrossAccount']!r}, sent False"
    assert item["Tags"] == labels, f"listed Tags {item['Tags']!r}, created with {labels!r}"
    assert item["DiscovererArn"] == made["DiscovererArn"], (
        f"listed ARN {item['DiscovererArn']!r} differs from the ARN CreateDiscoverer returned"
    )

    stopped = schemas.stop_discoverer(DiscovererId=disc_id)
    assert stopped["State"] == "STOPPED", f"StopDiscoverer answered State {stopped['State']!r}"

    item, described = _agreeing(ctx, schemas, bus_arn, disc_id, "STOPPED")
    assert item is not None, "the stopped discoverer dropped out of ListDiscoverers"
    assert item.get("State") == "STOPPED" and described.get("State") == "STOPPED", (
        f"after StopDiscoverer the list shows {item.get('State')!r} "
        f"and DescribeDiscoverer shows {described.get('State')!r}"
    )
    for field in _FIELDS:
        assert item.get(field) == described.get(field), (
            f"after the stop, {field}: ListDiscoverers gave {item.get(field)!r}, "
            f"DescribeDiscoverer gave {described.get(field)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
