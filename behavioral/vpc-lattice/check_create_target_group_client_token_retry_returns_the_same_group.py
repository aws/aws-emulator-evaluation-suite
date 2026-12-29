"""create-target-group-client-token-retry-returns-the-same-group."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-target-group-client-token-retry-returns-the-same-group'
GROUP = 'target-group-idempotency'
SERVICES = ['vpc-lattice']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _groups_named(vl, name: str) -> list[dict]:
    """Every LAMBDA target group in the account whose name is ``name``, across all pages."""
    found = []
    for page in vl.get_paginator("list_target_groups").paginate(targetGroupType="LAMBDA"):
        found.extend(g for g in page.get("items", []) if g["name"] == name)
    return found


def _listed_once(ctx, vl, name: str) -> list[dict]:
    """Poll the listing until it shows ``name``; a new group may take a moment to list."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        found = _groups_named(vl, name)
        if found or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Retrying CreateTargetGroup with the same client token and parameters returns the same group
    and creates no second one; the name alone, under a new token, fails with ConflictException.
    """
    vl = ctx.client("vpc-lattice")
    name = ctx.unique_name("sim2real-tgidem-")
    token = ctx.unique_name("tok-")
    request = {
        "name": name,
        "type": "LAMBDA",
        "config": {"lambdaEventStructureVersion": "V2"},
        "clientToken": token,
        "tags": {"sim2real": CHECK},
    }

    first = vl.create_target_group(**request)
    ctx.on_cleanup(_teardown(lambda i=first["id"]: vl.delete_target_group(targetGroupIdentifier=i),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"tg-[0-9a-z]{17}", first["id"]) and first["name"] == name, (
        f"the first create answered id {first['id']!r} and name {first['name']!r}"
    )
    arn = f"arn:aws:vpc-lattice:{ctx.region}:{ctx.account}:targetgroup/{first['id']}"
    assert first["arn"] == arn, f"the first create answered ARN {first['arn']!r}, expected {arn!r}"

    retry = vl.create_target_group(**request)
    if retry["id"] != first["id"]:
        ctx.on_cleanup(_teardown(
            lambda i=retry["id"]: vl.delete_target_group(targetGroupIdentifier=i),
            "ResourceNotFoundException"))
    assert (retry["id"], retry["arn"]) == (first["id"], first["arn"]), (
        f"the retry with the same token answered id {retry['id']!r}, expected the first "
        f"group's id {first['id']!r}"
    )
    assert retry["config"] == first["config"] and retry["type"] == "LAMBDA", (
        f"the retry answered config {retry['config']!r} type {retry['type']!r}; the first "
        f"answered config {first['config']!r}"
    )

    listed = _listed_once(ctx, vl, name)
    assert [g["id"] for g in listed] == [first["id"]], (
        f"ListTargetGroups shows {len(listed)} group(s) named after this run, expected exactly "
        f"the first one"
    )

    held = vl.get_target_group(targetGroupIdentifier=first["id"])
    assert held["config"].get("lambdaEventStructureVersion") == "V2", (
        f"GetTargetGroup reads config {held['config']!r}, expected lambdaEventStructureVersion V2"
    )

    fresh = dict(request, clientToken=ctx.unique_name("tok-"))
    try:
        stray = vl.create_target_group(**fresh)
    except ClientError as exc:
        error = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_teardown(
            lambda i=stray["id"]: vl.delete_target_group(targetGroupIdentifier=i),
            "ResourceNotFoundException"))
        raise AssertionError(
            f"a second create of name {name!r} under a new token succeeded with id {stray['id']!r}"
        )
    expected = (
        "ConflictException", f"Resource with name {name} already exists in account {ctx.account}."
    )
    assert error == expected, (
        f"a create reusing the name under a new token raised {error!r}, expected {expected!r}"
    )

    after = _groups_named(vl, name)
    assert [g["id"] for g in after] == [first["id"]], (
        f"after the refused create, ListTargetGroups shows {len(after)} group(s) with the name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
