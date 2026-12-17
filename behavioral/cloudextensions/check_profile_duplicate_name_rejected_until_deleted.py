"""profile-duplicate-name-rejected-until-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-duplicate-name-rejected-until-deleted"
GROUP = "profiles"
SERVICES = ["cloudextensions"]


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refused(fn):
    """The ClientError response ``fn()`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove(cx, profile_id):
    """Delete the profile; only its own not-found answer means it is already gone."""
    try:
        cx.delete_profile(identifier=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ids_named(cx, name):
    """Ids the name-filtered listing returns, across all pages, sorted."""
    ids = []
    for page in cx.get_paginator("list_profiles").paginate(name=name):
        ids.extend(item["id"] for item in page["items"])
    return sorted(ids)


def _settle(read, wanted, budget_s):
    """Re-read until ``read()`` equals ``wanted``; raises naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"listing stayed {seen!r}, expected {wanted!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second profile under a name already in use is refused with a conflict naming the holder,
    the holder is left untouched and alone under that name, and once it is deleted the same
    name is accepted again as a new profile.
    """
    cx = ctx.client("cloudextensions")
    name = ctx.unique_name("sim2real-behav-cxd-")
    other = ctx.unique_name("sim2real-behav-cxo-")

    first = cx.create_profile(name=name, description="Original holder", tags={"sim2real": CHECK})
    first_id = first["id"]
    ctx.on_cleanup(lambda pid=first_id: _remove(cx, pid))

    # The legal neighbour: a distinct name is accepted while the first profile exists.
    sibling = cx.create_profile(name=other, tags={"sim2real": CHECK})
    sibling_id = sibling["id"]
    ctx.on_cleanup(lambda pid=sibling_id: _remove(cx, pid))
    assert sibling_id != first_id, "two profiles with different names share one id"

    refusal = _refused(
        lambda: cx.create_profile(name=name, description="Second claimant", tags={"sim2real": CHECK})
    )
    got = (refusal["Error"]["Code"], refusal["Error"]["Message"])
    assert got == ("ConflictException", "Conflicting request"), f"duplicate name answered {got!r}"
    detail = refusal.get("conflict")
    assert detail == {
        "duplicateValue": {"field": "name", "value": name, "conflictsWith": first_id}
    }, f"the conflict detail was {detail!r}"

    budget = max(30.0, _left(ctx, 300.0) / 4)
    _settle(lambda: _ids_named(cx, name), [first_id], budget)
    holder = cx.get_profile(identifier=name)
    assert holder["id"] == first_id, "the name now resolves to a profile other than its holder"
    assert holder["description"] == "Original holder", (
        f"the refused request changed the holder's description to {holder.get('description')!r}"
    )

    cx.delete_profile(identifier=first_id)
    second = cx.create_profile(name=name, description="Second claimant", tags={"sim2real": CHECK})
    second_id = second["id"]
    ctx.on_cleanup(lambda pid=second_id: _remove(cx, pid))
    assert second_id != first_id, "the re-created profile reused the deleted profile's id"
    assert cx.get_profile(identifier=name)["id"] == second_id, (
        "after the holder was deleted, the name does not resolve to the new profile"
    )
    _settle(lambda: _ids_named(cx, name), [second_id], max(30.0, _left(ctx, 300.0) / 4))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
