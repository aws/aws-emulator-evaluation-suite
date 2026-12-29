"""create-target-group-reused-client-token-with-changed-parameters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-target-group-reused-client-token-with-changed-parameters-rejected'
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


def _refusal(ctx, vl, request: dict) -> tuple[str, str]:
    """The (code, message) a create refuses with; an accepted create is deleted, then fails."""
    try:
        made = vl.create_target_group(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_teardown(lambda i=made["id"]: vl.delete_target_group(targetGroupIdentifier=i),
                             "ResourceNotFoundException"))
    raise AssertionError(f"the create was accepted, answering id {made['id']!r}")


def _wait_s(ctx) -> float:
    """A listing poll's bound, inside what the runner leaves the check."""
    left = ctx.time_left()
    return 60.0 if left is None else max(5.0, min(60.0, left - 60))


def _names_listed(vl, *names: str) -> dict[str, list[str]]:
    """Target group ids per name, for each of ``names``, across every page of the listing."""
    found: dict[str, list[str]] = {n: [] for n in names}
    for page in vl.get_paginator("list_target_groups").paginate():
        for g in page.get("items", []):
            if g["name"] in found:
                found[g["name"]].append(g["id"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateTargetGroup retry that reuses a client token with a changed parameter fails with
    ConflictException and creates nothing; the identical retry still returns the original group.
    """
    vl = ctx.client("vpc-lattice")
    name = ctx.unique_name("sim2real-tgtok-")
    other = ctx.unique_name("sim2real-tgtok-")
    token = ctx.unique_name("tok-")
    original = {
        "name": name,
        "type": "LAMBDA",
        "config": {"lambdaEventStructureVersion": "V1"},
        "clientToken": token,
        "tags": {"sim2real": CHECK},
    }

    made = vl.create_target_group(**original)
    ctx.on_cleanup(_teardown(lambda i=made["id"]: vl.delete_target_group(targetGroupIdentifier=i),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"tg-[0-9a-z]{17}", made["id"]), (
        f"the create answered id {made['id']!r}, expected tg- and 17 lowercase alphanumerics"
    )
    arn = f"arn:aws:vpc-lattice:{ctx.region}:{ctx.account}:targetgroup/{made['id']}"
    assert made["arn"] == arn, f"the create answered ARN {made['arn']!r}, expected {arn!r}"

    first_seen = _names_listed(vl, name, other)
    until = time.monotonic() + _wait_s(ctx)
    while not first_seen[name] and time.monotonic() < until:
        time.sleep(2)
        first_seen = _names_listed(vl, name, other)
    assert first_seen[name] == [made["id"]], (
        f"ListTargetGroups shows {len(first_seen[name])} group(s) with the new name"
    )

    renamed = _refusal(ctx, vl, dict(original, name=other))
    expected = (
        "ConflictException",
        "The request uses the same client token as a previous, but non-identical request. "
        "Do not reuse a client token with different requests, unless the requests are identical.",
    )
    assert renamed == expected, (
        f"reusing the token under another name raised {renamed!r}, expected {expected!r}"
    )

    reconfigured = _refusal(ctx, vl, dict(original, config={"lambdaEventStructureVersion": "V2"}))
    assert reconfigured == expected, (
        f"reusing the token with another event structure version raised {reconfigured!r}, "
        f"expected {expected!r}"
    )

    listed = _names_listed(vl, name, other)
    assert listed == {name: [made["id"]], other: []}, (
        f"after the refused retries the listing holds {{name: {len(listed[name])} group(s), "
        f"other name: {len(listed[other])} group(s)}}, expected the original only"
    )
    held = vl.get_target_group(targetGroupIdentifier=made["id"])
    assert held["config"].get("lambdaEventStructureVersion") == "V1", (
        f"the original group reads config {held['config']!r} after the refused retries"
    )

    same = vl.create_target_group(**original)
    if same["id"] != made["id"]:
        ctx.on_cleanup(_teardown(
            lambda i=same["id"]: vl.delete_target_group(targetGroupIdentifier=i),
            "ResourceNotFoundException"))
    assert same["id"] == made["id"], (
        f"the identical retry answered id {same['id']!r}, expected the original {made['id']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
