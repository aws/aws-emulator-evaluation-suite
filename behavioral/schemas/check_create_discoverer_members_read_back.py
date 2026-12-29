"""create-discoverer-members-read-back."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-discoverer-members-read-back"
GROUP = "relation"
SERVICES = ["schemas"]

_ID = re.compile(r"[A-Za-z0-9._-]+")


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


def _own_bus(ctx, events, stem: str) -> str:
    """A new tagged event bus whose delete is registered; returns its ARN."""
    name = ctx.unique_name(stem)
    arn = events.create_event_bus(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "EventBusArn"
    ]
    ctx.on_cleanup(
        _teardown(lambda n=name: events.delete_event_bus(Name=n), "ResourceNotFoundException")
    )
    form = rf"arn:aws[a-z-]*:events:{re.escape(ctx.region)}:{ctx.account}:event-bus/{re.escape(name)}"
    assert re.fullmatch(form, arn), f"CreateEventBus returned ARN {arn!r}, not the event-bus form"
    return arn


def _discoverer_form(ctx, made) -> None:
    """The create's DiscovererId is a plain token and its ARN is the discoverer/<id> form."""
    disc_id = made["DiscovererId"]
    assert _ID.fullmatch(disc_id), f"CreateDiscoverer returned id {disc_id!r}"
    form = rf"arn:aws[a-z-]*:schemas:{re.escape(ctx.region)}:{ctx.account}:discoverer/{re.escape(disc_id)}"
    assert re.fullmatch(form, made["DiscovererArn"]), (
        f"CreateDiscoverer returned ARN {made['DiscovererArn']!r}, not discoverer/{disc_id}"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeDiscoverer returns the SourceArn, Description, CrossAccount and Tags CreateDiscoverer
    was given, and a discoverer created without CrossAccount reads back the documented true.
    """
    events = ctx.client("events")
    schemas = ctx.client("schemas")

    set_bus = _own_bus(ctx, events, "sim2real-cdisc-set-")
    wanted_tags = {"sim2real": CHECK, "stage": "audit", "cost-centre": "4410"}
    wanted_desc = "orders bus, same-account events only"
    made = schemas.create_discoverer(
        SourceArn=set_bus, Description=wanted_desc, CrossAccount=False, Tags=wanted_tags
    )
    set_id = made["DiscovererId"]
    ctx.on_cleanup(
        _teardown(lambda d=set_id: schemas.delete_discoverer(DiscovererId=d), "NotFoundException")
    )
    _discoverer_form(ctx, made)

    got = schemas.describe_discoverer(DiscovererId=set_id)
    assert got["DiscovererId"] == set_id, f"DescribeDiscoverer returned id {got['DiscovererId']!r}"
    assert got["DiscovererArn"] == made["DiscovererArn"], (
        f"DescribeDiscoverer ARN {got['DiscovererArn']!r} differs from the create's ARN"
    )
    assert got["SourceArn"] == set_bus, f"SourceArn read back as {got['SourceArn']!r}"
    assert got["Description"] == wanted_desc, f"Description read back as {got['Description']!r}"
    assert got["CrossAccount"] is False, f"CrossAccount read back as {got['CrossAccount']!r}"
    assert got["Tags"] == wanted_tags, f"Tags read back as {got['Tags']!r}, sent {wanted_tags!r}"

    default_bus = _own_bus(ctx, events, "sim2real-cdisc-dflt-")
    plain = schemas.create_discoverer(SourceArn=default_bus, Tags={"sim2real": CHECK})
    plain_id = plain["DiscovererId"]
    ctx.on_cleanup(
        _teardown(lambda d=plain_id: schemas.delete_discoverer(DiscovererId=d), "NotFoundException")
    )
    _discoverer_form(ctx, plain)

    dflt = schemas.describe_discoverer(DiscovererId=plain_id)
    assert dflt["SourceArn"] == default_bus, f"SourceArn read back as {dflt['SourceArn']!r}"
    assert dflt["CrossAccount"] is True, (
        f"a discoverer created without CrossAccount reads back {dflt.get('CrossAccount')!r}, "
        "not the documented default true"
    )
    assert plain_id != set_id, "two discoverers on different buses share one id"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
