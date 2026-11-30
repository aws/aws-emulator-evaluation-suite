"""cp-aws-cli-created-profile-is-searchable-through-the-sdk."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cp-aws-cli-created-profile-is-searchable-through-the-sdk"
GROUP = "profile-search"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh, tagged domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    tags_kw = kw.pop("Tags", {"sim2real-check": CHECK})
    cp.create_domain(DomainName=name, Tags=tags_kw, **kw)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))
    return name


def _synthetic_account(token: str, salt: str) -> str:
    """A synthetic 12-digit account number derived from this run's token.

    Derived from the run token rather than pinned to a literal 12-digit string, because a
    literal account id in a corpus check is both a fixed physical name and a credential-shaped
    string the finalizer scans for. The leading 7 keeps it outside the real-account space.
    """
    digest = hashlib.sha256((token + salt).encode()).hexdigest()
    return "7" + f"{int(digest[:16], 16) % 10 ** 11:011d}"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _search_all(cp, domain: str, key: str, value: str) -> list[dict]:
    """Every matching profile, hand-rolled over NextToken.

    SearchProfiles has NO paginator — cp.can_paginate("search_profiles") is False — so
    following "always paginate" through get_paginator would raise instead of paginating.
    """
    items: list[dict] = []
    token = None
    while True:
        kwargs = {"DomainName": domain, "KeyName": key, "Values": [value], "MaxResults": 20}
        if token:
            kwargs["NextToken"] = token
        resp = cp.search_profiles(**kwargs)
        items.extend(resp.get("Items") or [])
        token = resp.get("NextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A profile created through the `aws customer-profiles` CLI is found by the SDK with the same
    ProfileId: the CLI and the SDK are independent front ends over ONE store, not two.
    """
    cp = ctx.client("customer-profiles")
    require_tools("aws")

    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "cli")

    proc = subprocess.run(
        ["aws", "customer-profiles", "create-profile", "--domain-name", domain,
         "--account-number", account, "--region", ctx.region, "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, f"aws cli create-profile failed: {proc.stderr[-400:]!r}"
    cli_id = json.loads(proc.stdout)["ProfileId"]
    assert cli_id, f"the CLI returned no ProfileId: {proc.stdout[:200]!r}"

    items = _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0,
        description="the CLI-created profile is findable through the SDK",
    )
    assert len(items) == 1, f"the SDK search returned {len(items)} items: {items!r}"
    assert items[0]["ProfileId"] == cli_id, (
        f"the SDK found ProfileId {items[0]['ProfileId']!r}, the CLI reported {cli_id!r}"
    )
    assert items[0]["AccountNumber"] == account, (
        f"the SDK reports AccountNumber {items[0]['AccountNumber']!r}, expected {account!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
