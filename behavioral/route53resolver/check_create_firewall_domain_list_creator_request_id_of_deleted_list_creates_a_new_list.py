"""create-firewall-domain-list-creator-request-id-of-deleted-list-creates-a-new-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-firewall-domain-list-creator-request-id-of-deleted-list-creates-a-new-list"
GROUP = "idempotency"
SERVICES = ["route53resolver"]

_TRACE_SUFFIX = re.compile(r' Trace Id: "[^"]*"$')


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


def _gone(r53r, list_id: str, budget_s: float = 60.0) -> tuple[str, str]:
    """(code, message) GetFirewallDomainList answers once the list no longer reads."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            r53r.get_firewall_domain_list(FirewallDomainListId=list_id)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], _TRACE_SUFFIX.sub("", err.get("Message", ""))
        assert time.monotonic() < deadline, f"the deleted list still reads after {budget_s} s"
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a domain list is deleted, CreateFirewallDomainList with its CreatorRequestId and name
    creates a new list with a new id, rather than answering with the deleted one.
    """
    r53r = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-behav-fdl-again-")[:64]
    token = ctx.unique_name("sim2real-crq-fdl-")
    tag = [{"Key": "sim2real", "Value": "fdl-token-after-delete"}]

    old = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag)
    old = old["FirewallDomainList"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", old["Id"]), f"the create returned list id {old['Id']!r}"
    ctx.on_cleanup(
        _teardown(lambda i=old["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                  "ResourceNotFoundException")
    )
    r53r.delete_firewall_domain_list(FirewallDomainListId=old["Id"])
    got = _gone(r53r, old["Id"])
    expected = (
        "ResourceNotFoundException",
        f'[RSLVR-02025] Can\u2019t find the resource with ID "{old["Id"]}".',
    )
    assert got == expected, f"reading the deleted list gave {got!r}, expected {expected!r}"

    new = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=name, Tags=tag)
    new = new["FirewallDomainList"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", new["Id"]), f"the second create returned list id {new['Id']!r}"
    ctx.on_cleanup(
        _teardown(lambda i=new["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                  "ResourceNotFoundException")
    )
    assert new["Id"] != old["Id"], "the create answered with the deleted list's id"
    read = r53r.get_firewall_domain_list(FirewallDomainListId=new["Id"])["FirewallDomainList"]
    assert (read["Name"], read["CreatorRequestId"]) == (name, token), (
        f"the new list reads name/token {read['Name']!r}/{read['CreatorRequestId']!r}"
    )
    assert read["Status"] == "COMPLETE", f"the new empty list reads status {read['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
