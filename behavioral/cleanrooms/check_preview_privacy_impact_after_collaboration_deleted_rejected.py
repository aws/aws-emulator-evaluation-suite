"""preview-privacy-impact-after-collaboration-deleted-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "preview-privacy-impact-after-collaboration-deleted-rejected"
GROUP = "privacy-budgets"
SERVICES = ["cleanrooms"]

_PARAMS = {"differentialPrivacy": {"epsilon": 8, "usersNoisePerQuery": 40}}


def _teardown(undo, *not_found):
    """Run undo(); a failed delete raises unless it names the resource as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _membership_state(cr, membership_id):
    return cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]


def _await_orphaned(ctx, cr, membership_id):
    """Poll the membership until it reports its collaboration deleted."""
    left = ctx.time_left()
    budget = 90.0 if left is None else max(10.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        state = _membership_state(cr, membership_id)
        if state == "COLLABORATION_DELETED":
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"membership still {state!r} after its collaboration was deleted")
        time.sleep(2)


def _close(cr, collab_id, memberships, ended, ctx):
    """Delete the collaboration unless the check already did, then each orphaned membership."""
    if not ended:
        _teardown(lambda: cr.delete_collaboration(collaborationIdentifier=collab_id),
                  "ResourceNotFoundException")()
    for membership_id in memberships:
        _await_orphaned(ctx, cr, membership_id)
        _teardown(lambda: cr.delete_membership(membershipIdentifier=membership_id),
                  "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A membership previews privacy impact while its collaboration is active; once the
    collaboration is deleted the same preview is refused with AccessDeniedException.
    """
    cr = ctx.client("cleanrooms")
    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crppd-"),
        description="preview after collaboration deletion",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="budget planner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    memberships, ended = [], []
    ctx.on_cleanup(lambda: _close(cr, collab_id, memberships, ended, ctx))
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    memberships.append(membership_id)

    control = cr.preview_privacy_impact(membershipIdentifier=membership_id, parameters=_PARAMS)
    rows = control["privacyImpact"]["differentialPrivacy"]["aggregations"]
    assert rows and all(r["maxCount"] > 0 for r in rows), (
        f"an active membership previewed no runnable aggregations: {rows!r}")

    cr.delete_collaboration(collaborationIdentifier=collab_id)
    ended.append(collab_id)
    state = _await_orphaned(ctx, cr, membership_id)
    assert state == "COLLABORATION_DELETED", f"membership status {state!r}"

    code, message = _refusal(
        lambda: cr.preview_privacy_impact(membershipIdentifier=membership_id, parameters=_PARAMS))
    assert code == "AccessDeniedException", (
        f"preview on a membership of a deleted collaboration gave {code!r}: {message!r}")
    expected = (f"Account {ctx.account} does not have an active membership in collaboration "
                f"{collab_id}.")
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
