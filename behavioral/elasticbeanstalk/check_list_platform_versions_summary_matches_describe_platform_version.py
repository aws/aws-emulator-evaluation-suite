"""list-platform-versions-summary-matches-describe-platform-version."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-platform-versions-summary-matches-describe-platform-version"
GROUP = "platform-versions"
SERVICES = ["elasticbeanstalk"]

_SCALARS = (
    "PlatformArn",
    "PlatformOwner",
    "PlatformStatus",
    "PlatformCategory",
    "OperatingSystemName",
    "OperatingSystemVersion",
    "PlatformLifecycleState",
    "PlatformVersion",
    "PlatformBranchName",
    "PlatformBranchLifecycleState",
)
_LISTS = ("SupportedTierList", "SupportedAddonList")


def _summaries(eb, filters):
    """Every summary of one filtered ListPlatformVersions listing, following NextToken."""
    rows, token = [], None
    for _ in range(40):
        req = {"Filters": filters, **({"NextToken": token} if token else {})}
        resp = eb.list_platform_versions(**req)
        rows.extend(resp["PlatformSummaryList"])
        token = resp.get("NextToken")
        if not token:
            return rows
    raise AssertionError("ListPlatformVersions still returned a NextToken after 40 pages")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For the same platform version, the ListPlatformVersions summary and the DescribePlatformVersion
    description agree on every member both carry.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_DescribePlatformVersion.html
    """
    eb = ctx.client("elasticbeanstalk")
    owner = {"Type": "PlatformOwner", "Operator": "=", "Values": ["AWSElasticBeanstalk"]}

    rows = _summaries(eb, [owner])
    picked = sorted(rows, key=lambda p: p["PlatformArn"])[:3]
    assert len(picked) == 3, f"the AWS-owned listing holds only {len(rows)} platform version(s)"

    for summary in picked:
        arn = summary["PlatformArn"]
        desc = eb.describe_platform_version(PlatformArn=arn)["PlatformDescription"]
        for side, view in (("list", summary), ("describe", desc)):
            blank = [m for m in (*_SCALARS, "SupportedTierList") if not view.get(m)]
            assert not blank, f"{side} of version {summary.get('PlatformVersion')!r} left {blank!r} empty"
        dropped = sorted(m for m in summary if m not in desc)
        assert not dropped, (
            f"describe of version {summary.get('PlatformVersion')!r} omits {dropped!r}, which the summary carries"
        )
        for member in _SCALARS:
            assert desc.get(member) == summary.get(member), (
                f"{member} of version {summary.get('PlatformVersion')!r}: list says "
                f"{summary.get(member)!r}, describe says {desc.get(member)!r}"
            )
        for member in _LISTS:
            assert sorted(desc.get(member) or []) == sorted(summary.get(member) or []), (
                f"{member} of version {summary.get('PlatformVersion')!r}: list says "
                f"{summary.get(member)!r}, describe says {desc.get(member)!r}"
            )
        assert desc["PlatformOwner"] == "AWSElasticBeanstalk", (
            f"describe of a version listed under the AWS owner filter names owner "
            f"{desc.get('PlatformOwner')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
