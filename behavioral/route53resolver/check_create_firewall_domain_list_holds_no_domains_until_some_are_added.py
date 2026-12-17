"""create-firewall-domain-list-holds-no-domains-until-some-are-added."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-firewall-domain-list-holds-no-domains-until-some-are-added"
GROUP = "firewall-domain-list"
SERVICES = ["route53resolver"]

_TAGS = [{"Key": "sim2real", "Value": "domain-list-starts-empty"}]
_DOMAINS = ["alpha.example.com.", "*.beta.example.org."]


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


def _domains(r53, list_id: str) -> list:
    """Every domain ListFirewallDomains reports for ``list_id``, across pages."""
    pages = r53.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id)
    return [d for page in pages for d in page["Domains"]]


def _settled(ctx, r53, list_id: str) -> dict:
    """The domain list once its Status leaves UPDATING; raises if it never does."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        dl = r53.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
        if dl["Status"] != "UPDATING":
            return dl
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still UPDATING at the deadline: {dl!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFirewallDomainList makes an empty list: ListFirewallDomains returns no domains and
    DomainCount is 0 until UpdateFirewallDomains adds some, after which it lists exactly those.
    """
    r53 = ctx.client("route53resolver")

    name = ctx.unique_name("sim2real-fdl-empty-")
    created = r53.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-fdl-cr-"), Name=name, Tags=_TAGS,
    )["FirewallDomainList"]
    list_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda d=list_id: r53.delete_firewall_domain_list(FirewallDomainListId=d),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id {list_id!r}"
    assert created["DomainCount"] == 0, f"create answered DomainCount {created['DomainCount']!r}"

    listed = _domains(r53, list_id)
    assert listed == [], f"a new domain list already lists domains {listed!r}"

    r53.update_firewall_domains(FirewallDomainListId=list_id, Operation="ADD", Domains=_DOMAINS)
    settled = _settled(ctx, r53, list_id)
    assert settled["Status"] == "COMPLETE", f"after ADD the list settled as {settled['Status']!r}"
    assert settled["DomainCount"] == len(_DOMAINS), (
        f"after adding {len(_DOMAINS)} domains DomainCount is {settled['DomainCount']!r}"
    )
    listed = _domains(r53, list_id)
    assert sorted(listed) == sorted(_DOMAINS), f"after ADD the list holds {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
