"""package-group-create-members-read-back-after-a-control-character-rejected."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "package-group-create-members-read-back-after-a-control-character-rejected"
GROUP = "package-groups"
SERVICES = ["codeartifact"]

_FIELDS = ("pattern", "arn", "domainName", "domainOwner", "description", "contactInfo",
           "createdTime")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and treats only the named not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _listed(ca, domain, pattern):
    pages = ca.get_paginator("list_package_groups").paginate(domain=domain, prefix="/generic/")
    return [g for page in pages for g in page["packageGroups"] if g["pattern"] == pattern]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreatePackageGroup refuses a description holding a control character and creates nothing; the
    same create with a space instead stores every member, which Describe and List read back as sent.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-pgread-").lower()
    namespace = ctx.unique_name("crew").lower()
    pattern = f"/generic/{namespace}/*"
    contact = "https://example.com/owners/build-crew"
    clean = "Paquets de l'équipe build — ü"
    dirty = "Paquets de l'équipe\tbuild — ü"
    group_tags = [{"key": "sim2real", "value": CHECK}, {"key": "cost-centre", "value": "4471"}]

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: ca.delete_package_group(domain=domain, packageGroup=pattern),
                             "ResourceNotFoundException"))

    refused = _refusal(lambda: ca.create_package_group(
        domain=domain, packageGroup=pattern, description=dirty, contactInfo=contact,
        tags=group_tags))
    expected = ("ValidationException",
                f"1 validation error detected: Value '{dirty}' at 'description' failed to satisfy "
                "constraint: Member must satisfy regular expression pattern: \\P{C}*")
    assert refused == expected, f"the control-character create answered {refused!r}"
    absent = _refusal(lambda: ca.describe_package_group(domain=domain, packageGroup=pattern))
    assert absent == ("ResourceNotFoundException",
                      f"Package Group not found not found. Package Group '{pattern}' in domain "
                      f"{domain} owned by account {ctx.account} does not exist"), (
        f"after the refused create DescribePackageGroup answered {absent!r}"
    )

    before = datetime.now(timezone.utc)
    created = ca.create_package_group(
        domain=domain, packageGroup=pattern, description=clean, contactInfo=contact,
        tags=group_tags)["packageGroup"]
    after = datetime.now(timezone.utc)
    stamp = created.get("createdTime")
    assert isinstance(stamp, datetime), f"CreatePackageGroup returned createdTime {stamp!r}"
    skew = timedelta(minutes=5)
    assert before - skew <= stamp <= after + skew, (
        f"createdTime {stamp!r} lies outside the create call's window {before!r}..{after!r}"
    )
    assert re.fullmatch(
        rf"arn:[a-z-]+:codeartifact:{re.escape(ctx.region)}:{ctx.account}:package-group/"
        rf"{re.escape(domain)}/generic/{re.escape(namespace)}/%2a", created["arn"]), (
        f"CreatePackageGroup returned an ARN of unexpected shape: {created['arn']!r}"
    )
    sent = {"pattern": pattern, "domainName": domain, "domainOwner": ctx.account,
            "description": clean, "contactInfo": contact}
    echoed = {k: created.get(k) for k in sent}
    assert echoed == sent, f"CreatePackageGroup echoed {echoed!r}, expected {sent!r}"

    described = ca.describe_package_group(domain=domain, packageGroup=pattern)["packageGroup"]
    assert {k: described.get(k) for k in sent} == sent, (
        f"DescribePackageGroup read {described!r}, expected the sent members {sent!r}"
    )
    read = {k: described.get(k) for k in _FIELDS}
    want = {k: created.get(k) for k in _FIELDS}
    assert read == want, f"DescribePackageGroup read {read!r}, expected {want!r}"
    assert described["parent"]["pattern"] == "/*", (
        f"the new group's parent is {described.get('parent')!r}, expected the root '/*'"
    )

    rows = _listed(ca, domain, pattern)
    assert len(rows) == 1, f"ListPackageGroups shows {len(rows)} rows for {pattern!r}: {rows!r}"
    assert {k: rows[0].get(k) for k in sent} == sent, (
        f"ListPackageGroups row {rows[0]!r}, expected the sent members {sent!r}"
    )
    row = {k: rows[0].get(k) for k in _FIELDS}
    assert row == want, f"ListPackageGroups row {row!r}, expected {want!r}"

    tag_set = {t["key"]: t["value"]
               for t in ca.list_tags_for_resource(resourceArn=created["arn"])["tags"]}
    assert tag_set == {"sim2real": CHECK, "cost-centre": "4471"}, (
        f"the group carries tags {tag_set!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
