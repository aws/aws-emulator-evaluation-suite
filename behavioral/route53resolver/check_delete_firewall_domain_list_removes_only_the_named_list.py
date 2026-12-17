"""delete-firewall-domain-list-removes-only-the-named-list."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-firewall-domain-list-removes-only-the-named-list'
GROUP = 'dns-firewall'
SERVICES = ['route53resolver']

_DOOMED_DOMAINS = ["alpha.example.com", "beta.example.com"]
_KEPT_DOMAINS = ["gamma.example.org"]


def _refused(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _untraced(message: str) -> str:
    """``message`` without the quoted trace id AWS appends; a message lacking one raises."""
    head, marker, trace = message.rpartition(' Trace Id: "')
    assert marker and trace.endswith('"'), f"no trailing trace id in {message!r}"
    return head


def _swallow_missing(delete, *codes: str):
    """A teardown calling ``delete()`` that treats only ``codes`` as already gone."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _until(read, accept, budget_s: float, label: str):
    """Re-read every 2 s until ``accept`` holds for the value; raise once ``budget_s`` passes."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f} s")
        time.sleep(2)


def _status(r53r, list_id: str) -> str:
    try:
        return r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _domains(r53r, list_id: str) -> list[str]:
    names: list[str] = []
    for page in r53r.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id):
        names.extend(page["Domains"])
    return sorted(names)


def _listed_ids(r53r) -> set[str]:
    ids: set[str] = set()
    for page in r53r.get_paginator("list_firewall_domain_lists").paginate():
        ids.update(item["Id"] for item in page["FirewallDomainLists"])
    return ids


def _make_list(ctx, r53r, label: str, domains: list[str]) -> str:
    made = r53r.create_firewall_domain_list(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name(f"sim2real-behav-fdl-{label}-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallDomainList"]
    list_id = made["Id"]
    ctx.on_cleanup(_swallow_missing(
        lambda i=list_id: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
        "ResourceNotFoundException"))
    assert isinstance(list_id, str) and re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), (
        f"the {label} create returned domain list id {list_id!r}")
    arn_shape = (f"arn:aws[a-z-]*:route53resolver:{re.escape(ctx.region)}:{ctx.account}"
                 f":firewall-domain-list/{list_id}")
    assert isinstance(made.get("Arn"), str) and re.fullmatch(arn_shape, made["Arn"]), (
        f"the {label} create returned an Arn of shape {made.get('Arn')!r}")
    r53r.update_firewall_domains(FirewallDomainListId=list_id, Operation="ADD", Domains=domains)
    _until(lambda: _status(r53r, list_id), lambda s: s == "COMPLETE", 120.0, f"{label} list")
    return list_id


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Deleting a domain list returns that list, then it no longer reads, lists or takes domains,
    while a sibling list created beside it keeps its id and its domains.
    """
    r53r = ctx.client("route53resolver")
    doomed = _make_list(ctx, r53r, "gone", _DOOMED_DOMAINS)
    kept = _make_list(ctx, r53r, "kept", _KEPT_DOMAINS)
    assert doomed != kept, "two creates with distinct request ids returned the same list id"

    held = _domains(r53r, doomed)
    assert held == sorted(d + "." for d in _DOOMED_DOMAINS), f"the list to delete holds {held!r}"

    answer = r53r.delete_firewall_domain_list(FirewallDomainListId=doomed)["FirewallDomainList"]
    assert (answer["Id"], answer["DomainCount"]) == (doomed, len(_DOOMED_DOMAINS)), (
        f"the delete answered {answer!r}")

    _until(lambda: _status(r53r, doomed), lambda s: s == "GONE", 120.0, "deleted list")
    gone = f'[RSLVR-02025] Can’t find the resource with ID "{doomed}".'
    probes = {
        "GetFirewallDomainList": lambda: r53r.get_firewall_domain_list(FirewallDomainListId=doomed),
        "ListFirewallDomains": lambda: r53r.list_firewall_domains(FirewallDomainListId=doomed),
        "UpdateFirewallDomains": lambda: r53r.update_firewall_domains(
            FirewallDomainListId=doomed, Operation="ADD", Domains=["delta.example.net"]),
        "DeleteFirewallDomainList": lambda: r53r.delete_firewall_domain_list(
            FirewallDomainListId=doomed),
    }
    for operation, probe in probes.items():
        code, msg = _refused(probe)
        assert (code, _untraced(msg)) == ("ResourceNotFoundException", gone), (
            f"{operation} on the deleted list gave {code!r}: {msg!r}")

    listed = _listed_ids(r53r)
    assert doomed not in listed, "ListFirewallDomainLists still lists the deleted list"
    assert kept in listed, "ListFirewallDomainLists lost the sibling list"
    sibling = r53r.get_firewall_domain_list(FirewallDomainListId=kept)["FirewallDomainList"]
    assert (sibling["Status"], sibling["DomainCount"]) == ("COMPLETE", len(_KEPT_DOMAINS)), (
        f"the sibling list reads {sibling!r}")
    kept_domains = _domains(r53r, kept)
    assert kept_domains == sorted(d + "." for d in _KEPT_DOMAINS), (
        f"the sibling list holds {kept_domains!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
