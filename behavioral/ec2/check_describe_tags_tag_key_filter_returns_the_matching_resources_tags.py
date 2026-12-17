"""describe-tags-tag-key-filter-returns-the-matching-resources-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-tag-key-filter-returns-the-matching-resources-tags"
GROUP = "filtering"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _option_set(ec2, ctx, extra: list[dict]) -> str:
    """A DHCP option set carrying the sim2real tag plus ``extra``; its teardown is registered."""
    resp = ec2.create_dhcp_options(
        DhcpConfigurations=[{"Key": "domain-name-servers", "Values": ["AmazonProvidedDNS"]}],
        TagSpecifications=[{
            "ResourceType": "dhcp-options",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, *extra],
        }],
    )
    dopt = resp["DhcpOptions"]["DhcpOptionsId"]
    ctx.on_cleanup(_teardown(lambda d=dopt: ec2.delete_dhcp_options(DhcpOptionsId=d),
                             "InvalidDhcpOptionID.NotFound"))
    return dopt


def _described(ec2, filters: list[dict], own: set[str]) -> set[tuple[str, str, str, str]]:
    """Every (resource id, resource type, key, value) DescribeTags returns for the check's own ids."""
    found = set()
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters,
                                                             PaginationConfig={"PageSize": 1000}):
        for t in page["Tags"]:
            if t["ResourceId"] in own:
                found.add((t["ResourceId"], t["ResourceType"], t["Key"], t["Value"]))
    return found


def _settle(ctx, read, want):
    """Re-read until ``read()`` equals ``want``; tags are eventually consistent in EC2."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {cap:.0f}s the read returned {sorted(got)!r}, "
                                 f"expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tag:<key> filter on DescribeTags returns only the tag with that key and an exact,
    case-sensitive value, ORs its values, ANDs with a key filter, and stops matching once the tag goes.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeTags.html
    """
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-stack-")

    test = _option_set(ec2, ctx, [{"Key": stack, "Value": "Test"}, {"Key": "Role", "Value": "web"}])
    prod = _option_set(ec2, ctx, [{"Key": stack, "Value": "Prod"}])
    lower = _option_set(ec2, ctx, [{"Key": stack, "Value": "test"}])
    own = {test, prod, lower}

    tag_test = [{"Name": f"tag:{stack}", "Values": ["Test"]}]
    want_test = {(test, "dhcp-options", stack, "Test")}
    got = _settle(ctx, lambda: _described(ec2, tag_test, own), want_test)
    assert got == want_test, f"tag:{stack}=Test described {sorted(got)!r}"

    both = [{"Name": f"tag:{stack}", "Values": ["Test", "Prod"]}]
    want_both = want_test | {(prod, "dhcp-options", stack, "Prod")}
    got_both = _settle(ctx, lambda: _described(ec2, both, own), want_both)
    assert got_both == want_both, f"two filter values described {sorted(got_both)!r}"

    same_key = _described(ec2, tag_test + [{"Name": "key", "Values": [stack]}], own)
    assert same_key == want_test, (
        f"tag:{stack}=Test AND key={stack} described {sorted(same_key)!r}, expected {want_test!r}"
    )
    other_key = tag_test + [{"Name": "key", "Values": ["Role"]}]
    got_other_key = _described(ec2, other_key, own)
    assert got_other_key == set(), (
        f"tag:{stack}=Test AND key=Role described {sorted(got_other_key)!r}, "
        "expected nothing: both filters apply to the same tag entry"
    )

    ec2.delete_tags(Resources=[test], Tags=[{"Key": stack}])
    after = _settle(ctx, lambda: _described(ec2, tag_test, own), set())
    assert after == set(), f"tag:{stack}=Test still described {sorted(after)!r} after DeleteTags"

    remaining = _described(ec2, [{"Name": "resource-id", "Values": [test]}], own)
    assert remaining == {(test, "dhcp-options", "sim2real", CHECK),
                         (test, "dhcp-options", "Role", "web")}, (
        f"the Test resource kept tags {sorted(remaining)!r} after its {stack} tag was deleted"
    )
    still_prod = _described(ec2, both, own)
    assert still_prod == {(prod, "dhcp-options", stack, "Prod")}, (
        f"the Prod resource no longer matched its filter value: {sorted(still_prod)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
