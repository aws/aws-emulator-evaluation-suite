"""next-generation-policy-listing-rejects-unissued-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "next-generation-policy-listing-rejects-unissued-token"
GROUP = "listing"
SERVICES = ["network-firewall"]

# Matches the NextToken pattern and length but was never returned by the service.
_UNISSUED_TOKEN = "Zm9yZ2VkLXBhZ2UtdG9rZW4tMDAwMDAwMDAwMDAw"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _first_page(nfw, ctx) -> dict:
    """Poll the first MaxResults=1 page until it carries a continuation token, and return it."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        page = nfw.list_firewall_policies_v2(MaxResults=1)
        if page.get("NextToken"):
            return page
        if time.monotonic() > deadline:
            raise AssertionError("a MaxResults=1 listing over two policies never returned a NextToken")
        time.sleep(2)


def _walk(nfw, token: str) -> list[list[tuple[str, str]]]:
    """Every MaxResults=1 page from ``token`` to the listing's end, as (Name, Arn) entries per page."""
    pages = []
    while token:
        if len(pages) >= 40:
            raise AssertionError("the policy listing still issued a NextToken after 40 pages of one entry")
        page = nfw.list_firewall_policies_v2(MaxResults=1, NextToken=token)
        pages.append([(p["Name"], p["Arn"]) for p in page["FirewallPoliciesV2"]])
        token = page.get("NextToken")
    return pages


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The Next Generation policy listing refuses a well-formed continuation token it never issued,
    while the token it did issue continues past the first page to both own policies, before and after.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_ListFirewallPoliciesV2.html
    """
    nfw = ctx.client("network-firewall")
    names = [ctx.unique_name("sim2real-behav-nfw-page-") for _ in range(2)]
    own = {}
    for name in names:
        created = nfw.create_firewall_policy_v2(
            FirewallPolicyV2Name=name,
            FirewallPolicyV2={"PolicyMode": "ENFORCE", "FirewallDefaultAction": "DROP"},
            Tags=[{"Key": "sim2real", "Value": "policy-listing-token"}],
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: nfw.delete_firewall_policy_v2(FirewallPolicyV2Name=n),
            "ResourceNotFoundException",
        ))
        arn = created["FirewallPolicyV2Response"]["FirewallPolicyV2Arn"]
        assert arn.startswith("arn:aws") and arn.endswith(f"/{name}"), (
            f"CreateFirewallPolicyV2 returned an ARN not ending in the policy name: {arn!r}"
        )
        own[name] = arn

    first = _first_page(nfw, ctx)
    first_entries = [(p["Name"], p["Arn"]) for p in first["FirewallPoliciesV2"]]
    assert len(first_entries) == 1, f"a MaxResults=1 first page held {len(first_entries)} entries"
    issued = first["NextToken"]

    before = _walk(nfw, issued)
    assert before and len(before[0]) == 1 and before[0] != first_entries, (
        f"the issued token did not continue past the first page: first page held "
        f"{len(first_entries)} entry, the continued page {len(before[0]) if before else 0}"
    )
    reached = first_entries + [entry for page in before for entry in page]
    for name, arn in own.items():
        hits = [e for e in reached if e[0] == name]
        assert hits == [(name, arn)], (
            f"the pages reached through the issued token listed an own policy {len(hits)} times "
            f"(expected once, with the ARN CreateFirewallPolicyV2 returned)"
        )

    got = _refusal(lambda: nfw.list_firewall_policies_v2(MaxResults=1, NextToken=_UNISSUED_TOKEN))
    assert got == ("InvalidRequestException", "Next token is invalid."), (
        f"an unissued NextToken was refused with {got!r}"
    )

    after = _walk(nfw, issued)
    own_before = [e for page in before for e in page if e[0] in own]
    own_after = [e for page in after for e in page if e[0] in own]
    assert own_after == own_before, (
        f"after the refusal the issued token reached {len(own_after)} own policies, "
        f"before it {len(own_before)}, or in another order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
