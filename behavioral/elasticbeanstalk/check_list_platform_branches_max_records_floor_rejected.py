"""list-platform-branches-max-records-floor-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-platform-branches-max-records-floor-rejected"
GROUP = "platform-branches"
SERVICES = ["elasticbeanstalk"]

_SUPPORTED = [{"Attribute": "LifecycleState", "Operator": "=", "Values": ["supported"]}]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _all_branch_names(eb) -> list[str]:
    """Every supported branch name, following NextToken to the end."""
    names: list[str] = []
    token = None
    for _ in range(20):
        kwargs = {"Filters": _SUPPORTED, "MaxRecords": 100}
        if token:
            kwargs["NextToken"] = token
        page = eb.list_platform_branches(**kwargs)
        names += [b["BranchName"] for b in page["PlatformBranchSummaryList"]]
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError(f"ListPlatformBranches still paging after 20 pages; {len(names)} names so far")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPlatformBranches serves MaxRecords 1, its documented floor, as one-branch pages that a
    NextToken walks to a different branch, and refuses MaxRecords 0 with a ValidationError."""
    # Client-side validation would refuse MaxRecords 0 before it reached the service.
    eb = ctx.client("elasticbeanstalk", config=Config(parameter_validation=False))

    every = _all_branch_names(eb)
    assert len(set(every)) >= 2, (
        f"the supported filter must list at least two branches for a one-branch page to page on; "
        f"got {len(every)}"
    )

    first = eb.list_platform_branches(Filters=_SUPPORTED, MaxRecords=1)
    page1 = first["PlatformBranchSummaryList"]
    assert len(page1) == 1, f"MaxRecords=1 returned {len(page1)} branches, expected exactly 1"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, (
        f"MaxRecords=1 over {len(every)} branches must return a NextToken; got {token!r}"
    )
    assert page1[0]["BranchName"] in every, (
        f"MaxRecords=1 returned {page1[0]['BranchName']!r}, which the full listing does not hold"
    )
    assert page1[0]["LifecycleState"].lower() == "supported", (
        f"the supported filter returned a branch in state {page1[0]['LifecycleState']!r}"
    )

    second = eb.list_platform_branches(Filters=_SUPPORTED, MaxRecords=1, NextToken=token)
    page2 = second["PlatformBranchSummaryList"]
    assert len(page2) == 1, f"the second MaxRecords=1 page held {len(page2)} branches, expected 1"
    assert page2[0]["BranchName"] in every, (
        f"the second page returned {page2[0]['BranchName']!r}, which the full listing does not hold"
    )
    assert page2[0]["BranchName"] != page1[0]["BranchName"], (
        f"following NextToken returned the first page's branch {page1[0]['BranchName']!r} again"
    )

    got = _refusal(lambda: eb.list_platform_branches(Filters=_SUPPORTED, MaxRecords=0))
    assert got == (
        "ValidationError",
        "1 validation error detected: Value '0' at 'maxRecords' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"MaxRecords=0 was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
