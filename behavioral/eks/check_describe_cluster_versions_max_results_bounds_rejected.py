"""describe-cluster-versions-max-results-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-cluster-versions-max-results-bounds-rejected"
GROUP = "pagination"
SERVICES = ["eks"]

_BOUNDS_MESSAGE = "MaxResults must be between 0 to 100"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _versions(page: dict) -> list[str]:
    return [v["clusterVersion"] for v in page["clusterVersions"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeClusterVersions serves maxResults 0, 1 and 100 and refuses 101 with its bounds
    message; pages of one version each join to the listing a 100-version page returns.
    """
    # Client-side range validation would stop maxResults=0 before it is sent.
    eks = ctx.client("eks", config=Config(parameter_validation=False))

    full = eks.describe_cluster_versions(maxResults=100)
    at_max = _versions(full)
    assert at_max, f"maxResults=100 returned no versions: {full!r}"
    assert len(at_max) <= 100, f"maxResults=100 returned {len(at_max)} versions"
    assert len(set(at_max)) == len(at_max), f"maxResults=100 repeats a version: {at_max!r}"
    assert full.get("nextToken") is None, (
        f"{len(at_max)} versions fit one 100-version page, yet a nextToken came back"
    )

    # Walk one version per page, at most as many pages as the 100-version listing holds versions.
    joined: list[str] = []
    token = None
    for _ in range(len(at_max)):
        kw = {"maxResults": 1}
        if token:
            kw["nextToken"] = token
        page = eks.describe_cluster_versions(**kw)
        got = _versions(page)
        assert len(got) == 1, f"maxResults=1 served {got!r} after {joined!r}"
        joined.extend(got)
        token = page.get("nextToken")
        if not token:
            break
    assert sorted(joined) == sorted(at_max), (
        f"pages of one joined to {sorted(joined)!r}, the 100-version page held {sorted(at_max)!r}"
    )

    # The service's range starts at 0: a zero page size serves the whole listing.
    at_zero = _versions(eks.describe_cluster_versions(maxResults=0))
    assert sorted(at_zero) == sorted(at_max), (
        f"maxResults=0 served {sorted(at_zero)!r}, maxResults=100 served {sorted(at_max)!r}"
    )

    got = _refusal(lambda: eks.describe_cluster_versions(maxResults=101))
    assert got == ("InvalidParameterException", _BOUNDS_MESSAGE), (
        f"maxResults=101 answered {got!r}, expected {('InvalidParameterException', _BOUNDS_MESSAGE)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
