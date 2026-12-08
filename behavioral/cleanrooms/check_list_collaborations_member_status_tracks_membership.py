"""list-collaborations-member-status-tracks-membership."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-collaborations-member-status-tracks-membership"
GROUP = "collaboration-listing"
SERVICES = ["cleanrooms"]

# The model's UUID shape for Clean Rooms resource ids.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_collaboration(cr, cid: str) -> None:
    """Delete the collaboration; AWS answers a gone one with this exact refusal."""
    try:
        cr.delete_collaboration(collaborationIdentifier=cid)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == ("AccessDeniedException", f"No such collaboration: {cid}"):
            return
        raise


def _listed(cr, **filters) -> dict:
    """Every collaboration summary ListCollaborations returns under ``filters``, by id."""
    found = {}
    for page in cr.get_paginator("list_collaborations").paginate(**filters):
        for summary in page["collaborationList"]:
            found[summary["id"]] = summary
    return found


def _poll(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds or the time left runs out."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCollaborations files the creator's own collaboration under INVITED until it joins,
    then only under ACTIVE with its membership, and drops it once both are deleted.
    """
    cr = ctx.client("cleanrooms")
    name = ctx.unique_name("sim2real-behav-cr-lst-")

    collab = cr.create_collaboration(
        name=name,
        description="member status listing",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="lister",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]
    collab_id = collab["id"]
    ctx.on_cleanup(lambda cid=collab_id: _delete_collaboration(cr, cid))
    assert _UUID.fullmatch(collab_id), f"collaboration id is not a UUID ({len(collab_id)} chars)"
    assert collab["memberStatus"] == "INVITED", (
        f"a new collaboration's creator should start INVITED, got {collab['memberStatus']!r}"
    )

    invited = _poll(ctx, lambda: _listed(cr, memberStatus="INVITED"),
                    lambda v: collab_id in v, "the new collaboration listed under INVITED")
    row = invited[collab_id]
    assert (row["name"], row["memberStatus"]) == (name, "INVITED"), (
        f"INVITED listing row has name/status {(row['name'], row['memberStatus'])!r}"
    )
    assert "membershipId" not in row, f"no membership exists yet, but the row carries {row!r}"
    assert row["creatorAccountId"] == ctx.account, (
        f"creatorAccountId is shaped {len(row['creatorAccountId'])} chars, not the caller's account"
    )
    assert collab_id not in _listed(cr, memberStatus="ACTIVE"), (
        "the collaboration listed under ACTIVE before the creator joined it"
    )

    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]

    def _drop_membership(cid=collab_id, mid=membership_id) -> None:
        # The creator's membership is refused deletion while its collaboration exists.
        _delete_collaboration(cr, cid)
        _teardown(lambda: cr.delete_membership(membershipIdentifier=mid),
                  "ResourceNotFoundException")()

    ctx.on_cleanup(_drop_membership)
    assert _UUID.fullmatch(membership_id), f"membership id is not a UUID ({len(membership_id)} chars)"

    active = _poll(ctx, lambda: _listed(cr, memberStatus="ACTIVE"),
                   lambda v: collab_id in v, "the joined collaboration listed under ACTIVE")
    row = active[collab_id]
    assert (row["memberStatus"], row.get("membershipId")) == ("ACTIVE", membership_id), (
        f"ACTIVE row status/membership is {(row['memberStatus'], row.get('membershipId'))!r}"
    )
    assert row.get("membershipArn", "").endswith(f":membership/{membership_id}"), (
        f"ACTIVE row membershipArn {row.get('membershipArn')!r} does not name the membership"
    )
    _poll(ctx, lambda: _listed(cr, memberStatus="INVITED"),
          lambda v: collab_id not in v, "the joined collaboration leaving the INVITED listing")

    cr.delete_collaboration(collaborationIdentifier=collab_id)
    cr.delete_membership(membershipIdentifier=membership_id)
    _poll(ctx, lambda: _listed(cr), lambda v: collab_id not in v,
          "the deleted collaboration leaving the unfiltered listing")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
