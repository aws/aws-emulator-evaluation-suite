"""update-firewall-domains-domain-length-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-firewall-domains-domain-length-bounds-rejected'
GROUP = 'firewall-domains'
SERVICES = ['route53resolver']

_TRACE_TAIL = re.compile(r' Trace Id: "1-[0-9a-f]{8}-[0-9a-f]{24}"')
_BOUNDS = (
    "Member must satisfy constraint: [Member must have length less than or equal to 255, "
    "Member must have length greater than or equal to 1]"
)
_SUFFIX = ".example.org"
_LIST_ID = re.compile(r"rslvr-fdl-[0-9a-f]{16}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted, answering {answer!r}")


def _untraced(message: str) -> str:
    """The message with its trailing trace id removed; raise when it carries none."""
    head, sep, tail = message.partition(" Trace Id: ")
    assert sep and _TRACE_TAIL.fullmatch(sep + tail), f"no trailing trace id in {message!r}"
    return head


def _domain(length: int) -> str:
    """A name of ``length`` characters under a reserved domain, in labels of at most 63."""
    labels = ["p" * 63, "q" * 63, "r" * 63]
    head = ".".join(labels) + "."
    name = head + "s" * (length - len(head) - len(_SUFFIX)) + _SUFFIX
    assert len(name) == length and all(len(part) <= 63 for part in name.split("."))
    return name


def _settled(r53r, list_id: str, budget_s: float) -> dict:
    """Poll the domain list until its status is COMPLETE; raise past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        found = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
        if found["Status"] == "COMPLETE":
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still {found['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _domains(r53r, list_id: str) -> list[str]:
    out: list[str] = []
    for page in r53r.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id):
        out.extend(page["Domains"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 254-character domain is stored with a trailing period (255 in all); a 255-character one
    passes the length bound but is refused as invalid, and 256 characters or an empty one break it.
    """
    r53r = ctx.client("route53resolver", config=Config(parameter_validation=False))
    left = ctx.time_left()
    budget_s = 120.0 if left is None else max(10.0, min(120.0, left - 30))

    name = ctx.unique_name("sim2real-behav-rsv-dlen")[:64]
    created = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-dlen"),
        Name=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallDomainList"]
    list_id = created["Id"]
    ctx.on_cleanup(_teardown(
        lambda i=list_id: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
        "ResourceNotFoundException",
    ))
    assert _LIST_ID.fullmatch(list_id), f"the domain list id {list_id!r} is not a domain list id"
    _settled(r53r, list_id, budget_s)

    fits, at_max, over_max = _domain(254), _domain(255), _domain(256)

    def adding(value: str):
        return lambda: r53r.update_firewall_domains(
            FirewallDomainListId=list_id, Operation="ADD", Domains=[value]
        )

    adding(fits)()
    stored = _settled(r53r, list_id, budget_s)
    assert stored["DomainCount"] == 1, f"after one ADD the list reads {stored!r}"
    assert _domains(r53r, list_id) == [fits + "."], (
        f"the list holds {_domains(r53r, list_id)!r}, not the added name with a trailing period"
    )

    code, message = _refused(adding(at_max))
    got = (code, _untraced(message))
    expected = (
        "ValidationException",
        f'[RSLVR-02020] The request contains domains that aren’t valid. Example: "{at_max}.". '
        "Correct the domains and try again. ",
    )
    assert got == expected, f"a 255-character domain gave {got!r}"

    got = _refused(adding(over_max))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{over_max}]' at 'domains' "
        f"failed to satisfy constraint: {_BOUNDS}",
    )
    assert got == expected, f"a 256-character domain gave {got!r}"

    got = _refused(adding(""))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[]' at 'domains' failed to satisfy constraint: {_BOUNDS}",
    )
    assert got == expected, f"an empty domain gave {got!r}"

    after = _settled(r53r, list_id, budget_s)
    held = _domains(r53r, list_id)
    assert (after["DomainCount"], held) == (1, [fits + "."]), (
        f"after the refusals the list counts {after['DomainCount']!r} and holds {held!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
