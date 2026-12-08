"""package-group-update-replaces-description-and-contact-but-keeps-identity."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'package-group-update-replaces-description-and-contact-but-keeps-identity'
GROUP = 'package-groups'
SERVICES = ['codeartifact']

_PATTERN = "/generic/billing/*"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summary(ca, domain, pattern, want_description, budget_s):
    """The ListPackageGroups row for ``pattern`` once it carries ``want_description``."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = [g for page in ca.get_paginator("list_package_groups").paginate(
            domain=domain, prefix="/generic/") for g in page["packageGroups"]]
        mine = [g for g in rows if g["pattern"] == pattern]
        if mine and mine[0].get("description") == want_description:
            return mine[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListPackageGroups never showed {pattern!r} with the updated description; "
                f"last rows {mine!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating a package group replaces its description and contact information, keeps its
    pattern, ARN, parent and creation time, and every later read reflects the new values.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-pgupdate-")

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))

    before = ca.create_package_group(
        domain=domain, packageGroup=_PATTERN, description="Invoices team packages",
        contactInfo="invoices@example.com", tags=[{"key": "sim2real", "value": CHECK}],
    )["packageGroup"]
    ctx.on_cleanup(_teardown(lambda: ca.delete_package_group(domain=domain, packageGroup=_PATTERN),
                             "ResourceNotFoundException"))
    arn_re = (rf"^arn:aws:codeartifact:{re.escape(ctx.region)}:{ctx.account}:"
              rf"package-group/{re.escape(domain)}/.+$")
    assert re.match(arn_re, before["arn"]), f"CreatePackageGroup ARN shape: {before['arn']!r}"
    assert before["description"] == "Invoices team packages", (
        f"CreatePackageGroup echoed description {before.get('description')!r}"
    )

    updated = ca.update_package_group(
        domain=domain, packageGroup=_PATTERN, description="Ledger team packages",
        contactInfo="ledger@example.com",
    )["packageGroup"]
    echo = {k: updated.get(k) for k in ("pattern", "arn", "domainName", "domainOwner",
                                        "description", "contactInfo")}
    assert echo == {"pattern": _PATTERN, "arn": before["arn"], "domainName": domain,
                    "domainOwner": ctx.account, "description": "Ledger team packages",
                    "contactInfo": "ledger@example.com"}, (
        f"UpdatePackageGroup answered {echo!r}"
    )
    assert updated["createdTime"] == before["createdTime"], (
        f"the update moved createdTime from {before['createdTime']!r} to {updated['createdTime']!r}"
    )
    assert updated["parent"]["pattern"] == "/*", (
        f"the updated group's parent is {updated.get('parent')!r}, expected the root group"
    )

    read = ca.describe_package_group(domain=domain, packageGroup=_PATTERN)["packageGroup"]
    seen = (read["pattern"], read["description"], read["contactInfo"], read["arn"],
            read["createdTime"], read["parent"]["pattern"])
    assert seen == (_PATTERN, "Ledger team packages", "ledger@example.com", before["arn"],
                    before["createdTime"], "/*"), (
        f"DescribePackageGroup after the update read {seen!r}"
    )

    budget = max(30.0, min(120.0, ctx.time_left() / 4))
    row = _summary(ca, domain, _PATTERN, "Ledger team packages", budget)
    listed = (row["contactInfo"], row["arn"], row["createdTime"], row["parent"]["pattern"])
    assert listed == ("ledger@example.com", before["arn"], before["createdTime"], "/*"), (
        f"ListPackageGroups row after the update was {row!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
