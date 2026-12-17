"""profile-lifecycle-defaults-and-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-lifecycle-defaults-and-listing"
GROUP = "profiles"
SERVICES = ["cloudextensions"]


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_profile(cx, profile_id):
    """Delete the profile; only its own not-found answer means it is already gone."""
    try:
        cx.delete_profile(identifier=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed_ids(cx, name):
    """Ids of every profile the name-filtered listing returns, across all pages."""
    found = []
    for page in cx.get_paginator("list_profiles").paginate(name=name):
        found.extend(item["id"] for item in page["items"])
    return found


def _until(read, wanted, budget_s):
    """Re-read until ``read()`` equals ``wanted``; raises naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == wanted:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"read stayed {seen!r}, expected {wanted!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A profile made without extension defaults resolves by id and by name to one record that
    uses runtime credentials, starts with no entries and an unchanged update time, is listed
    under its name, and once deleted is neither readable, listed nor deletable again.
    """
    cx = ctx.client("cloudextensions")
    name = ctx.unique_name("sim2real-behav-cxp-")
    note = "Profile for a nightly report job"

    made = cx.create_profile(name=name, description=note, tags={"sim2real": CHECK})
    profile_id = made["id"]
    ctx.on_cleanup(lambda pid=profile_id: _drop_profile(cx, pid))

    assert made["name"] == name, f"create answered name {made['name']!r}, sent {name!r}"
    assert made["entryCount"] == 0, f"a new profile reports {made['entryCount']!r} entries"
    assert made["createdAt"] == made["updatedAt"], (
        f"a never-updated profile has createdAt {made['createdAt']!r} "
        f"but updatedAt {made['updatedAt']!r}"
    )
    want_arn = f"arn:aws:cloudextensions:{ctx.region}:{ctx.account}:profiles/{profile_id}"
    assert made["arn"] == want_arn, f"create answered an ARN of shape {made['arn']!r}"

    by_id = cx.get_profile(identifier=profile_id)
    by_name = cx.get_profile(identifier=name)
    for label, got in (("id", by_id), ("name", by_name)):
        assert got["id"] == profile_id, f"reading by {label} resolved a different profile"
        assert got["name"] == name, f"reading by {label} gave name {got['name']!r}"
        assert got["description"] == note, (
            f"reading by {label} gave description {got.get('description')!r}"
        )
        assert got["arn"] == want_arn, f"reading by {label} gave ARN {got['arn']!r}"
        auth = got["extensionDefaults"]["interfaceDefaults"]["http"]["authentication"]
        assert auth == {"runtimeCredentials": {}}, (
            f"with no authentication set, reading by {label} reported {auth!r}"
        )

    budget = max(30.0, _left(ctx, 300.0) / 4)
    _until(lambda: _listed_ids(cx, name), [profile_id], budget)

    cx.delete_profile(identifier=profile_id)

    assert _refusal(lambda: cx.get_profile(identifier=profile_id)) == (
        "ResourceNotFoundException",
        "Resource cannot be found",
    ), "a deleted profile must no longer be readable by id"
    assert _refusal(lambda: cx.get_profile(identifier=name)) == (
        "ResourceNotFoundException",
        "Resource cannot be found",
    ), "a deleted profile must no longer be readable by name"
    assert _refusal(lambda: cx.delete_profile(identifier=profile_id)) == (
        "ResourceNotFoundException",
        "Resource cannot be found",
    ), "deleting an already-deleted profile must be refused"
    _until(lambda: _listed_ids(cx, name), [], max(30.0, _left(ctx, 300.0) / 4))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
