"""cp-search-profiles-pages-with-nexttoken-and-exposes-no-paginator."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-search-profiles-pages-with-nexttoken-and-exposes-no-paginator"
GROUP = "profile-search"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh, tagged domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    kw.setdefault("Tags", {"sim2real": CHECK})
    cp.create_domain(DomainName=name, **kw)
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


def _walk_pages(cp, domain: str, account: str, page_size: int) -> list[list[str]]:
    """Every page of ProfileIds for one account, following NextToken by hand.

    Bounded: an emulator that returns the same NextToken forever would otherwise spin.
    """
    pages: list[list[str]] = []
    token = None
    for _ in range(20):
        kwargs = {"DomainName": domain, "KeyName": "_account", "Values": [account],
                  "MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        resp = cp.search_profiles(**kwargs)
        pages.append([i["ProfileId"] for i in resp.get("Items") or []])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"the NextToken walk did not terminate within 20 pages: {pages!r}")


def _walk(cp, domain: str, account: str, page_size: int) -> list[str]:
    return [pid for page in _walk_pages(cp, domain, account, page_size) for pid in page]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchProfiles has no botocore paginator, so a caller must follow NextToken by hand; with
    MaxResults=1 over three matching profiles, the hand-rolled walk resumes page to page, visits
    each profile exactly once and stops only once a page omits the token.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "page")

    assert cp.can_paginate("search_profiles") is False, (
        "cp.can_paginate('search_profiles') is True; real botocore declares no paginator for "
        "SearchProfiles, so a caller must follow NextToken by hand"
    )

    minted = {cp.create_profile(DomainName=domain, AccountNumber=account)["ProfileId"]
              for _ in range(3)}
    assert len(minted) == 3, f"expected 3 distinct ProfileIds, got {minted!r}"
    _poll(
        lambda: len(_walk(cp, domain, account, 20)),
        lambda got: got == 3,
        timeout_s=60.0, interval_s=2.0, description="all three profiles are indexed",
    )

    pages = _walk_pages(cp, domain, account, 1)
    assert len(pages) >= 3, (
        f"MaxResults=1 over 3 matching profiles produced {len(pages)} page(s); each page must "
        f"carry at most one item, so at least 3 are needed"
    )
    walked = [pid for page in pages for pid in page]
    assert len(walked) == len(set(walked)), (
        f"the NextToken walk returned a profile twice: {walked!r}"
    )
    assert set(walked) == minted, (
        f"the paged walk collected {sorted(walked)!r}, the three profiles created are "
        f"{sorted(minted)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
