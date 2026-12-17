"""create-firewall-domain-list-retry-with-same-creator-request-id-returns-the-first-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-firewall-domain-list-retry-with-same-creator-request-id-returns-the-first-list"
GROUP = "idempotency"
SERVICES = ["route53resolver"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids_named(r53r, name: str) -> list[str]:
    pages = r53r.get_paginator("list_firewall_domain_lists").paginate()
    return sorted(d["Id"] for page in pages for d in page["FirewallDomainLists"] if d["Name"] == name)


def _settled(read, want, budget_s: float = 60.0):
    """``read()`` polled until it equals ``want`` or the budget runs out; the last value either way."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateFirewallDomainList with the same CreatorRequestId and parameters returns the
    first list and creates nothing more, while a fresh CreatorRequestId with the same name does.
    """
    r53r = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-behav-fdl-idem-")[:64]
    token = ctx.unique_name("sim2real-crq-fdl-")
    tag = [{"Key": "sim2real", "Value": CHECK[:256]}]

    first = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag)
    first = first["FirewallDomainList"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", first["Id"]), f"the create returned list id {first['Id']!r}"
    arn = rf"arn:[^:]+:route53resolver:{re.escape(ctx.region)}:{ctx.account}:firewall-domain-list/{first['Id']}"
    assert re.fullmatch(arn, first["Arn"]), f"the create returned list ARN {first['Arn']!r}"
    ctx.on_cleanup(
        _teardown(lambda i=first["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                  "ResourceNotFoundException")
    )

    retry = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag)
    retry = retry["FirewallDomainList"]
    if retry["Id"] != first["Id"]:
        ctx.on_cleanup(
            _teardown(lambda i=retry["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                      "ResourceNotFoundException")
        )
    for member in ("Id", "Arn", "Name", "CreatorRequestId", "CreationTime"):
        assert retry.get(member) == first.get(member), (
            f"the retried create returned {member}={retry.get(member)!r}, "
            f"the first returned {first.get(member)!r}"
        )

    read = r53r.get_firewall_domain_list(FirewallDomainListId=first["Id"])["FirewallDomainList"]
    assert read["CreatorRequestId"] == token, (
        f"GetFirewallDomainList returned CreatorRequestId {read['CreatorRequestId']!r}, expected {token!r}"
    )
    assert read["DomainCount"] == 0, f"a new list holds {read['DomainCount']!r} domains, expected 0"

    listed = _settled(lambda: _ids_named(r53r, name), [first["Id"]])
    assert listed == [first["Id"]], (
        f"after the retry {len(listed)} list(s) carry the name, expected exactly the first one"
    )

    other = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-crq-fdl-"), Name=name, Tags=tag
    )["FirewallDomainList"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", other["Id"]), f"the fresh-token create returned id {other['Id']!r}"
    ctx.on_cleanup(
        _teardown(lambda i=other["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                  "ResourceNotFoundException")
    )
    assert other["Id"] != first["Id"], "a fresh CreatorRequestId returned the existing list instead of a new one"
    both = sorted([first["Id"], other["Id"]])
    listed = _settled(lambda: _ids_named(r53r, name), both)
    assert listed == both, (
        f"with two distinct CreatorRequestIds {len(listed)} list(s) carry the name, expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
