"""get-resource-shares-owner-filter-separates-own-shares."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-shares-owner-filter-separates-own-shares"
GROUP = "resource-share-listing"
SERVICES = ["ram"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(ram, owner: str, name: str) -> list:
    """Every share GetResourceShares returns for ``owner`` under the name ``name``, all pages."""
    out, token = [], None
    while True:
        kwargs = {"resourceOwner": owner, "name": name}
        if token:
            kwargs["nextToken"] = token
        page = ram.get_resource_shares(**kwargs)
        out.extend(page["resourceShares"])
        token = page.get("nextToken")
        if not token:
            return out


def _delete_share(ram, arn: str) -> None:
    """Delete the share, then wait until a read reports it DELETED."""
    ram.delete_resource_share(resourceShareArn=arn)
    deadline = time.monotonic() + 60
    while True:
        rows = ram.get_resource_shares(resourceOwner="SELF", resourceShareArns=[arn])["resourceShares"]
        if not rows or rows[0]["status"] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"share status stayed {rows[0]['status']!r} after the delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetResourceShares with resourceOwner SELF returns a share this account created, owned by it,
    while the same name queried as OTHER-ACCOUNTS returns none of this account's shares.

    Reference: https://docs.aws.amazon.com/ram/latest/APIReference/API_GetResourceShares.html
    """
    ram = ctx.client("ram")
    name = ctx.unique_name("sim2real-ram-owner-")

    made = ram.create_resource_share(
        name=name, allowExternalPrincipals=False, tags=[{"key": "sim2real", "value": CHECK}]
    )["resourceShare"]
    arn = made["resourceShareArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_share(ram, a), "UnknownResourceException"))
    assert re.fullmatch(
        rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:resource-share/[0-9a-f-]{{36}}", arn
    ), f"CreateResourceShare returned an ARN of unexpected shape ({len(arn)} chars)"

    deadline = time.monotonic() + 60
    while True:
        own = _listed(ram, "SELF", name)
        if any(s["resourceShareArn"] == arn for s in own):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"SELF never listed the new share; it listed {len(own)} share(s)")
        time.sleep(2)

    assert [s["resourceShareArn"] for s in own] == [arn], (
        f"SELF under the check's unique name listed {len(own)} share(s), expected only the new one"
    )
    row = own[0]
    assert row["owningAccountId"] == ctx.account, (
        f"the listed share names an owning account that is not the caller ({len(row['owningAccountId'])} chars)"
    )
    assert (row["name"], row["status"], row["allowExternalPrincipals"]) == (name, "ACTIVE", False), (
        f"SELF listed name/status/external {(row['name'] == name, row['status'], row['allowExternalPrincipals'])!r}, "
        f"expected the check's name, ACTIVE and False"
    )

    others = _listed(ram, "OTHER-ACCOUNTS", name)
    assert [s["resourceShareArn"] for s in others if s["resourceShareArn"] == arn] == [], (
        "OTHER-ACCOUNTS listed the share this account created"
    )
    assert all(s["owningAccountId"] != ctx.account for s in others), (
        f"OTHER-ACCOUNTS listed {len(others)} share(s), some owned by the caller"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
