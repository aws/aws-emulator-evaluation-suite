"""create-firewall-domain-list-reused-creator-request-id-with-other-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-firewall-domain-list-reused-creator-request-id-with-other-name-rejected"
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


def _names_with_prefix(r53r, prefix: str) -> dict[str, str]:
    pages = r53r.get_paginator("list_firewall_domain_lists").paginate()
    return {
        d["Name"]: d["Id"]
        for page in pages
        for d in page["FirewallDomainLists"]
        if d["Name"].startswith(prefix)
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreatorRequestId already used for one domain list, sent again with a different name, is
    refused and creates no list of that name; the same name under a fresh token is created.
    """
    r53r = ctx.client("route53resolver")
    stem = ctx.unique_name("sim2real-behav-fdl-reuse-")[:56]
    first_name, second_name = f"{stem}-one", f"{stem}-two"
    token = ctx.unique_name("sim2real-crq-fdl-")
    tag = [{"Key": "sim2real", "Value": "fdl-token-reuse"}]

    first = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=first_name, Tags=tag)
    first = first["FirewallDomainList"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", first["Id"]), f"the create returned list id {first['Id']!r}"
    ctx.on_cleanup(
        _teardown(lambda i=first["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                  "ResourceNotFoundException")
    )

    try:
        accepted = r53r.create_firewall_domain_list(CreatorRequestId=token, Name=second_name, Tags=tag)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], _TRACE_SUFFIX.sub("", err.get("Message", "")))
    else:
        made = accepted["FirewallDomainList"]
        if made["Id"] != first["Id"]:
            ctx.on_cleanup(
                _teardown(lambda i=made["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                          "ResourceNotFoundException")
            )
        raise AssertionError(f"the reused CreatorRequestId with another name was accepted: {made!r}")
    # The refusal names the list that already holds the token.
    expected = (
        "ValidationException",
        "[RSLVR-02000] A creator request ID with this name already exists: "
        f'"{first["Id"]}". Enter a different name.',
    )
    assert got == expected, f"reusing the token with another name gave {got!r}, expected {expected!r}"

    held = r53r.get_firewall_domain_list(FirewallDomainListId=first["Id"])["FirewallDomainList"]
    assert held["Name"] == first_name, (
        f"the refused create renamed the first list to {held['Name']!r}, expected {first_name!r}"
    )
    listed = _names_with_prefix(r53r, stem)
    assert second_name not in listed, "the refused create still left a list with the second name"

    control = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-crq-fdl-"), Name=second_name, Tags=tag
    )["FirewallDomainList"]
    ctx.on_cleanup(
        _teardown(lambda i=control["Id"]: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
                  "ResourceNotFoundException")
    )
    assert control["Name"] == second_name, f"the control create named its list {control['Name']!r}"
    deadline = time.monotonic() + 60
    while set(_names_with_prefix(r53r, stem)) != {first_name, second_name}:
        assert time.monotonic() < deadline, "ListFirewallDomainLists never showed both own lists"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
