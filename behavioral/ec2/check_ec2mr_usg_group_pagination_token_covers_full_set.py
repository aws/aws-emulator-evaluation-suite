"""ec2mr-usg-group-pagination-token-covers-full-set."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-usg-group-pagination-token-covers-full-set"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']

_PAGE = 5


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging DescribeSecurityGroups at N over N+1 groups yields every group exactly once,
    matching an unpaged read of the same filter. A truncating or repeating implementation
    returns a well-formed first page but the wrong total.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.79.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    scope = [{"Name": "vpc-id", "Values": [vpc]}]

    # The VPC already holds its default group, so creating _PAGE more puts the total at _PAGE + 1
    # — one past the page size, which is what forces a second page and a token.
    expected = {
        g["GroupId"] for g in ec2.describe_security_groups(Filters=scope)["SecurityGroups"]
    }
    assert len(expected) == 1, (
        f"a new VPC holds {len(expected)} group(s) {sorted(expected)!r}, expected only its default"
    )

    for i in range(_PAGE):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-usg-page{i}-"),
            Description="pagination fixture", VpcId=vpc,
            TagSpecifications=_tagspec("security-group"),
        )["GroupId"]
        ctx.on_cleanup(lambda g=gid: ec2.delete_security_group(GroupId=g))
        expected.add(gid)

    assert len(expected) == _PAGE + 1, (
        f"expected {_PAGE + 1} groups in {vpc!r} after seeding, have {len(expected)}"
    )

    assert ec2.can_paginate("describe_security_groups") is True, (
        "describe_security_groups is not pageable on this client, so the "
        "paginated enumeration cannot be reproduced"
    )

    pages = []
    for page in ec2.get_paginator("describe_security_groups").paginate(
        Filters=scope, PaginationConfig={"PageSize": _PAGE}
    ):
        pages.append([g["GroupId"] for g in page["SecurityGroups"]])

    assert len(pages) >= 2, (
        f"paging {_PAGE + 1} groups at PageSize={_PAGE} produced {len(pages)} page(s) with sizes "
        f"{[len(p) for p in pages]!r}; more than one page is required, otherwise the token was "
        f"never exercised"
    )
    assert len(pages[0]) == _PAGE, (
        f"the first page held {len(pages[0])} groups, expected the requested {_PAGE}"
    )

    flat = [gid for p in pages for gid in p]
    assert len(flat) == len(set(flat)), (
        f"the paged enumeration returned {len(flat)} rows but only {len(set(flat))} distinct group "
        f"ids — a repeated group inflates any count derived from the pages"
    )
    assert set(flat) == expected, (
        f"the paged enumeration covered {sorted(set(flat))!r}, expected {sorted(expected)!r}; "
        f"missing {sorted(expected - set(flat))!r} and unexpected {sorted(set(flat) - expected)!r}"
    )

    # An unpaged read of the same filter agrees — the page size must not change the answer, only
    # its delivery.
    unpaged = {
        g["GroupId"] for g in ec2.describe_security_groups(Filters=scope)["SecurityGroups"]
    }
    assert unpaged == set(flat), (
        f"an unpaged read returned {sorted(unpaged)!r} while the paged read returned "
        f"{sorted(set(flat))!r} — the two must agree"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
