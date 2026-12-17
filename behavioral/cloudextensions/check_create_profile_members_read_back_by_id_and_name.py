"""create-profile-members-read-back-by-id-and-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-profile-members-read-back-by-id-and-name"
GROUP = "profile-lifecycle"
SERVICES = ["cloudextensions"]

_DESCRIPTION = "Shared settings for the order intake service in staging"
_DEFAULTS = {"interfaceDefaults": {"http": {"authentication": {"none": True}}}}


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


def _read(cx, identifier: str, ctx) -> dict:
    """GetProfile on ``identifier``, polled while a just-created profile is not yet readable."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(60.0, max(left - 20, 5.0)) if left is not None else 60.0)
    while True:
        try:
            return cx.get_profile(identifier=identifier)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"the created profile never became readable: {exc}") from exc
        time.sleep(1.0)


def _listed(cx, name: str, pid: str, ctx) -> list:
    """The name-filtered ListProfiles items with id ``pid``, polled until the profile is listed."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(60.0, max(left - 20, 5.0)) if left is not None else 60.0)
    while True:
        pages = cx.get_paginator("list_profiles").paginate(name=name)
        listed = [p for page in pages for p in page["items"] if p["id"] == pid]
        if listed or time.monotonic() > deadline:
            return listed
        time.sleep(1.0)


def _members(profile: dict) -> dict:
    """The members a create sets or the service assigns, without timestamps or metadata."""
    keep = ("id", "name", "arn", "description", "extensionDefaults", "entryCount")
    return {k: profile.get(k) for k in keep}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetProfile by id and by name returns the name, description and extension defaults that
    CreateProfile set, the same id, ARN and creation time, and no entries; the name-filtered
    listing lists it once.
    """
    cx = ctx.client("cloudextensions")
    name = ctx.unique_name("sim2real-cx-")

    made = cx.create_profile(
        name=name,
        description=_DESCRIPTION,
        extensionDefaults=_DEFAULTS,
        tags={"sim2real": CHECK},
    )
    pid = made["id"]
    ctx.on_cleanup(
        _teardown(lambda p=pid: cx.delete_profile(identifier=p), "ResourceNotFoundException")
    )
    assert re.match(r"^[a-z0-9]{10,63}$", pid), f"profile id has shape {pid!r}"
    assert re.match(
        rf"^arn:aws[a-z-]*:cloudextensions:{re.escape(ctx.region)}:{ctx.account}:[a-z]+/\S+$",
        made["arn"],
    ), f"profile ARN has shape {made['arn']!r}"

    expected = {
        "id": pid,
        "name": name,
        "arn": made["arn"],
        "description": _DESCRIPTION,
        "extensionDefaults": _DEFAULTS,
        "entryCount": 0,
    }
    assert _members(made) == expected, f"CreateProfile answered {_members(made)!r}"

    by_id = _read(cx, pid, ctx)
    assert _members(by_id) == expected, f"GetProfile by id returned {_members(by_id)!r}"
    by_name = _read(cx, name, ctx)
    assert _members(by_name) == expected, f"GetProfile by name returned {_members(by_name)!r}"
    assert by_id["createdAt"] == made["createdAt"], (
        f"createdAt read back as {by_id['createdAt']!r}, created as {made['createdAt']!r}"
    )

    listed = _listed(cx, name, pid, ctx)
    assert len(listed) == 1, f"ListProfiles filtered by name lists the profile {len(listed)} times"
    assert listed[0]["name"] == name, f"ListProfiles names it {listed[0]['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
