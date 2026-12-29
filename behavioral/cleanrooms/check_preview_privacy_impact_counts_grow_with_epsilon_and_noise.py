"""preview-privacy-impact-counts-grow-with-epsilon-and-noise."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "preview-privacy-impact-counts-grow-with-epsilon-and-noise"
GROUP = "privacy-budgets"
SERVICES = ["cleanrooms"]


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


def _close_collaboration(cr, collab_id, memberships, ctx):
    """Delete the collaboration, then the creator's membership once it reads as orphaned."""
    _teardown(lambda: cr.delete_collaboration(collaborationIdentifier=collab_id),
              "ResourceNotFoundException")()
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 10.0))
    for membership_id in memberships:
        deadline = time.monotonic() + budget
        while True:
            state = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
            if state == "COLLABORATION_DELETED":
                _teardown(lambda: cr.delete_membership(membershipIdentifier=membership_id),
                          "ResourceNotFoundException")()
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"membership still {state!r} after its collaboration was deleted")
            time.sleep(2)


def _preview(cr, membership_id, epsilon, noise):
    """The previewed maximum count per aggregation type for one epsilon and noise pair."""
    impact = cr.preview_privacy_impact(
        membershipIdentifier=membership_id,
        parameters={"differentialPrivacy": {"epsilon": epsilon, "usersNoisePerQuery": noise}},
    )["privacyImpact"]["differentialPrivacy"]["aggregations"]
    counts = {}
    for row in impact:
        assert row["type"] not in counts, f"aggregation type {row['type']!r} previewed twice: {impact!r}"
        assert isinstance(row["maxCount"], int) and row["maxCount"] >= 0, (
            f"maxCount for {row['type']!r} is {row['maxCount']!r}, not a non-negative integer")
        counts[row["type"]] = row["maxCount"]
    assert counts, f"preview for epsilon {epsilon} and noise {noise} listed no aggregations"
    return counts


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Previewing a privacy budget estimates, per aggregation type, more runnable aggregations for a
    larger epsilon and for more noise per query, over the same set of aggregation types.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/userguide/dp-settings.html
    """
    cr = ctx.client("cleanrooms")
    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crppi-"),
        description="privacy impact preview",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="analyst",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    memberships = []
    ctx.on_cleanup(lambda: _close_collaboration(cr, collab_id, memberships, ctx))
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    memberships.append(membership_id)

    base = _preview(cr, membership_id, 5, 30)
    more_epsilon = _preview(cr, membership_id, 15, 30)
    more_noise = _preview(cr, membership_id, 5, 90)
    widest = _preview(cr, membership_id, 20, 100)
    narrowest = _preview(cr, membership_id, 1, 10)

    kinds = set(base)
    for label, counts in (("epsilon 15", more_epsilon), ("noise 90", more_noise),
                          ("epsilon 20 noise 100", widest), ("epsilon 1 noise 10", narrowest)):
        assert set(counts) == kinds, (
            f"preview at {label} lists types {sorted(counts)!r}, the base preview {sorted(kinds)!r}")

    flat = {k: (base[k], more_epsilon[k]) for k in kinds if more_epsilon[k] <= base[k]}
    assert not flat, (
        f"raising epsilon from 5 to 15 did not raise these counts (before, after): {flat!r}")
    flat = {k: (base[k], more_noise[k]) for k in kinds if more_noise[k] <= base[k]}
    assert not flat, (
        f"raising noise from 30 to 90 did not raise these counts (before, after): {flat!r}")
    flat = {k: (narrowest[k], widest[k]) for k in kinds if widest[k] <= narrowest[k]}
    assert not flat, (
        f"the widest budget does not allow more of these than the narrowest (narrow, wide): {flat!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
