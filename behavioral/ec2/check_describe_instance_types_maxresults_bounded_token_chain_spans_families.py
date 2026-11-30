"""describe-instance-types-maxresults-bounded-token-chain-spans-families."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-instance-types-maxresults-bounded-token-chain-spans-families"
GROUP = "reference-data"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceTypes with MaxResults=5 returns exactly 5 items per page across a
    three-page pairwise-disjoint token chain; a continuation with no MaxResults returns a full
    default page of 100, disjoint from all three, with a further NextToken.
    """
    ec2 = ctx.client("ec2")
    max_results = 5

    page1 = ec2.describe_instance_types(MaxResults=max_results)
    types1 = page1["InstanceTypes"]
    assert len(types1) == max_results, f"expected {max_results} items on page 1, got {len(types1)}"
    token1 = page1.get("NextToken")
    assert token1, "expected page 1 to carry a NextToken"

    page2 = ec2.describe_instance_types(MaxResults=max_results, NextToken=token1)
    types2 = page2["InstanceTypes"]
    assert len(types2) == max_results, f"expected {max_results} items on page 2, got {len(types2)}"
    token2 = page2.get("NextToken")
    assert token2, "expected page 2 to carry a NextToken"

    page3 = ec2.describe_instance_types(MaxResults=max_results, NextToken=token2)
    types3 = page3["InstanceTypes"]
    assert len(types3) == max_results, f"expected {max_results} items on page 3, got {len(types3)}"
    token3 = page3.get("NextToken")
    assert token3, "expected page 3 to carry a NextToken"

    names1 = [t["InstanceType"] for t in types1]
    names2 = [t["InstanceType"] for t in types2]
    names3 = [t["InstanceType"] for t in types3]
    set1, set2, set3 = set(names1), set(names2), set(names3)
    assert len(set1) == max_results, f"expected page 1 names unique, got {names1}"
    assert len(set2) == max_results, f"expected page 2 names unique, got {names2}"
    assert len(set3) == max_results, f"expected page 3 names unique, got {names3}"
    assert not (set1 & set2), f"expected page 1 and page 2 disjoint, overlap {set1 & set2}"
    assert not (set1 & set3), f"expected page 1 and page 3 disjoint, overlap {set1 & set3}"
    assert not (set2 & set3), f"expected page 2 and page 3 disjoint, overlap {set2 & set3}"

    seen = set1 | set2 | set3

    default_page = 100
    page4 = ec2.describe_instance_types(NextToken=token3)
    types4 = page4["InstanceTypes"]
    assert len(types4) == default_page, (
        f"expected the MaxResults-less continuation to return the default page of {default_page}, "
        f"got {len(types4)}"
    )
    assert page4.get("NextToken"), "expected the default-size continuation page to carry a NextToken"
    names4 = {t["InstanceType"] for t in types4}
    assert len(names4) == default_page, f"expected the continuation page names unique, got {len(names4)}"
    assert not (names4 & seen), (
        f"expected the MaxResults-less continuation disjoint from every prior page, "
        f"overlap {names4 & seen}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
