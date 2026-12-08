"""instance-type-offerings-page-chain-matches-the-unpaged-listing."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "instance-type-offerings-page-chain-matches-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["ec2"]

_PAGE = 5
_FAMILY = ["t3.nano", "t3.micro", "t3.small", "t3.medium", "t3.large", "t3.xlarge", "t3.2xlarge"]


def _key(offer):
    return (offer["InstanceType"], offer["LocationType"], offer["Location"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following NextToken at MaxResults 5 through a filtered offering listing yields exactly the
    offerings one unpaged call returns, none twice, ending on a page with no token.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/Query-Requests.html
    """
    ec2 = ctx.client("ec2")
    request = {
        "LocationType": "availability-zone",
        "Filters": [{"Name": "instance-type", "Values": _FAMILY}],
    }
    whole = ec2.describe_instance_type_offerings(**request)
    assert not whole.get("NextToken"), "an unpaged filtered listing returned a NextToken"
    expected = sorted(_key(o) for o in whole["InstanceTypeOfferings"])
    assert len(expected) > _PAGE, (
        f"the filtered listing holds {len(expected)} offerings, too few to need a second page"
    )
    types = sorted({k[0] for k in expected})
    assert set(types) <= set(_FAMILY), f"the filter let through other types: {types!r}"

    pages, token = [], None
    for _ in range(40):
        kwargs = dict(request, MaxResults=_PAGE)
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_instance_type_offerings(**kwargs)
        pages.append(resp["InstanceTypeOfferings"])
        token = resp.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError("the NextToken chain did not end within 40 pages")

    sizes = [len(p) for p in pages]
    assert all(n <= _PAGE for n in sizes), f"page sizes {sizes!r} exceed MaxResults {_PAGE}"
    assert len(pages) >= 2, f"{len(expected)} offerings at MaxResults {_PAGE} came in one page"
    listed = [_key(o) for p in pages for o in p]
    assert len(listed) == len(set(listed)), (
        f"{len(listed) - len(set(listed))} offering(s) appeared on more than one page"
    )
    assert sorted(listed) == expected, (
        f"the page chain held {len(listed)} offerings, the unpaged call {len(expected)}; "
        f"only paged {sorted(set(listed) - set(expected))!r}, "
        f"only unpaged {sorted(set(expected) - set(listed))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
