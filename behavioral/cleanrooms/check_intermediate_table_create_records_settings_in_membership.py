"""intermediate-table-create-records-settings-in-membership."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intermediate-table-create-records-settings-in-membership"
GROUP = "intermediate-tables"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SQL = "SELECT order_ref FROM orders_source"


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found answers count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] in codes:
                return
            # A deleted collaboration answers AccessDeniedException "No such collaboration: <id>".
            if err["Code"] == "AccessDeniedException" and err.get("Message", "").startswith("No such collaboration"):
                return
            raise

    return run_it


def _retire_membership(ctx, cr, collab_id, membership_id):
    """Delete the collaboration, then the creator's membership once it reads COLLABORATION_DELETED."""

    def run_it() -> None:
        _gone_ok(lambda: cr.delete_collaboration(collaborationIdentifier=collab_id),
                 "ResourceNotFoundException")()
        deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 10))
        while True:
            try:
                status = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status in ("COLLABORATION_DELETED", "REMOVED"):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"membership still reads {status!r} after its collaboration was deleted")
            time.sleep(2)
        _gone_ok(lambda: cr.delete_membership(membershipIdentifier=membership_id),
                 "ResourceNotFoundException")()

    return run_it


def _listed_ids(cr, membership_id):
    ids = []
    token = None
    while True:
        kw = {"membershipIdentifier": membership_id}
        if token:
            kw["nextToken"] = token
        page = cr.list_intermediate_tables(**kw)
        ids.extend(s["id"] for s in page["intermediateTableSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An intermediate table created in a membership starts CREATED, keeps its name, description,
    retention, query and tags, and is read back by Get and List; omitted retention is 30 days.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/userguide/create-intermediate-table.html
    """
    cr = ctx.client("cleanrooms")
    account = ctx.account
    region = ctx.region

    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-itc-collab-"),
        description="single member collaboration for cached results",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]
    collab_id = collab["id"]
    ctx.on_cleanup(_gone_ok(lambda c=collab_id: cr.delete_collaboration(collaborationIdentifier=c),
                            "ResourceNotFoundException"))
    assert _UUID.match(collab_id), f"collaboration id {collab_id!r} is not a UUID"

    membership = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]
    membership_id = membership["id"]
    ctx.on_cleanup(_retire_membership(ctx, cr, collab_id, membership_id))
    assert _UUID.match(membership_id), f"membership id {membership_id!r} is not a UUID"

    name = ctx.unique_name("sim2real_itc_cache_").replace("-", "_")
    created = cr.create_intermediate_table(
        membershipIdentifier=membership_id,
        name=name,
        description="cached order references",
        populationAnalysisConfiguration={"sqlParameters": {"queryString": _SQL}},
        retentionInDays=7,
        tags={"sim2real": CHECK, "stage": "cache"},
    )["intermediateTable"]
    table_id = created["id"]
    ctx.on_cleanup(_gone_ok(
        lambda m=membership_id, t=table_id: cr.delete_intermediate_table(
            membershipIdentifier=m, intermediateTableIdentifier=t),
        "ResourceNotFoundException"))
    assert _UUID.match(table_id), f"intermediate table id {table_id!r} is not a UUID"

    arn_pattern = re.compile(
        rf"^arn:aws:cleanrooms:{re.escape(region)}:{account}:membership/{membership_id}"
        rf"/intermediatetable/{table_id}$"
    )
    assert arn_pattern.match(created["arn"]), f"intermediate table arn {created['arn']!r} has the wrong form"
    expected = {
        "name": name,
        "description": "cached order references",
        "membershipId": membership_id,
        "membershipArn": membership["arn"],
        "collaborationId": collab_id,
        "collaborationArn": collab["arn"],
        "retentionInDays": 7,
        "status": "CREATED",
        "populationAnalysisConfiguration": {"sqlParameters": {"queryString": _SQL}},
    }
    got = {k: created.get(k) for k in expected}
    assert got == expected, f"CreateIntermediateTable returned {got!r}, expected {expected!r}"

    read = cr.get_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=table_id
    )["intermediateTable"]
    read_back = {k: read.get(k) for k in expected}
    assert read_back == expected, f"GetIntermediateTable returned {read_back!r}, expected {expected!r}"
    assert read["arn"] == created["arn"], "GetIntermediateTable returned a different arn than the create"

    listed = _listed_ids(cr, membership_id)
    assert listed.count(table_id) == 1, (
        f"ListIntermediateTables listed the new table {listed.count(table_id)} times, expected once"
    )

    tag_map = cr.list_tags_for_resource(resourceArn=created["arn"])["tags"]
    assert tag_map == {"sim2real": CHECK, "stage": "cache"}, f"tags on the intermediate table are {tag_map!r}"

    second_name = ctx.unique_name("sim2real_itc_default_").replace("-", "_")
    second = cr.create_intermediate_table(
        membershipIdentifier=membership_id,
        name=second_name,
        populationAnalysisConfiguration={"sqlParameters": {"queryString": _SQL}},
        tags={"sim2real": CHECK},
    )["intermediateTable"]
    second_id = second["id"]
    ctx.on_cleanup(_gone_ok(
        lambda m=membership_id, t=second_id: cr.delete_intermediate_table(
            membershipIdentifier=m, intermediateTableIdentifier=t),
        "ResourceNotFoundException"))
    assert _UUID.match(second_id), f"second intermediate table id {second_id!r} is not a UUID"
    assert second_id != table_id, "two intermediate tables were given the same id"
    second_read = cr.get_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=second_id
    )["intermediateTable"]
    assert second_read.get("retentionInDays") == 30, (
        f"a table created without retentionInDays reads {second_read.get('retentionInDays')!r}, expected 30"
    )
    assert second_read["name"] == second_name, f"second table name reads {second_read['name']!r}"
    assert set(_listed_ids(cr, membership_id)) >= {table_id, second_id}, (
        "ListIntermediateTables does not list both intermediate tables of the membership"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
