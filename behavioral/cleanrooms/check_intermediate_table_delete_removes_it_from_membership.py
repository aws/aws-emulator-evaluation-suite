"""intermediate-table-delete-removes-it-from-membership."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intermediate-table-delete-removes-it-from-membership"
GROUP = "intermediate-tables"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _masked(refusal, **ids):
    """The (code, message) refusal with each run-specific id replaced by its ``<name>`` placeholder."""
    code, message = refusal
    for name, value in ids.items():
        message = (message or "").replace(value, f"<{name}>")
    return code, message


def _table_ids(cr, membership_id):
    found = []
    token = None
    while True:
        kw = {"membershipIdentifier": membership_id}
        if token:
            kw["nextToken"] = token
        page = cr.list_intermediate_tables(**kw)
        found.extend(s["id"] for s in page["intermediateTableSummaries"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting an intermediate table removes it from Get and List while its sibling stays, and
    Get and a second delete of the removed table answer ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/apireference/API_DeleteIntermediateTable.html
    """
    cr = ctx.client("cleanrooms")

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-itd-collab-"),
        description="single member collaboration for table removal",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_gone_ok(lambda c=collab_id: cr.delete_collaboration(collaborationIdentifier=c),
                            "ResourceNotFoundException"))
    assert _UUID.match(collab_id), f"collaboration id {collab_id!r} is not a UUID"

    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"]
    ctx.on_cleanup(_retire_membership(ctx, cr, collab_id, membership_id))
    assert _UUID.match(membership_id), f"membership id {membership_id!r} is not a UUID"

    ids = {}
    for role in ("doomed", "kept"):
        tid = cr.create_intermediate_table(
            membershipIdentifier=membership_id,
            name=ctx.unique_name(f"sim2real_itd_{role}_").replace("-", "_"),
            populationAnalysisConfiguration={"sqlParameters": {"queryString": "SELECT marker FROM marker_source"}},
            tags={"sim2real": CHECK},
        )["intermediateTable"]["id"]
        ctx.on_cleanup(_gone_ok(
            lambda m=membership_id, t=tid: cr.delete_intermediate_table(
                membershipIdentifier=m, intermediateTableIdentifier=t),
            "ResourceNotFoundException"))
        assert _UUID.match(tid), f"{role} intermediate table id {tid!r} is not a UUID"
        ids[role] = tid
    doomed, kept = ids["doomed"], ids["kept"]

    before = _table_ids(cr, membership_id)
    assert {doomed, kept} <= set(before), "ListIntermediateTables does not list both new tables"

    out = cr.delete_intermediate_table(membershipIdentifier=membership_id, intermediateTableIdentifier=doomed)
    status = out["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"DeleteIntermediateTable answered HTTP {status}, expected 204"

    got = _refusal(lambda: cr.get_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=doomed))
    expected = (
        "ResourceNotFoundException",
        "The intermediate table: <table_id> does not exist for membership: <membership_id>. "
        "Confirm the intermediate table exists and try again.",
    )
    got = _masked(got, table_id=doomed, membership_id=membership_id)
    assert got == expected, f"GetIntermediateTable on the deleted table gave {got!r}, expected {expected!r}"

    after = _table_ids(cr, membership_id)
    assert doomed not in after, "ListIntermediateTables still lists the deleted table"
    assert kept in after, "ListIntermediateTables lost the table that was not deleted"
    survivor = cr.get_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=kept)["intermediateTable"]
    assert survivor["status"] == "CREATED", f"the kept table reads status {survivor['status']!r}"

    again = _refusal(lambda: cr.delete_intermediate_table(
        membershipIdentifier=membership_id, intermediateTableIdentifier=doomed))
    again = _masked(again, table_id=doomed, membership_id=membership_id)
    assert again == expected, f"a second delete of the removed table gave {again!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
