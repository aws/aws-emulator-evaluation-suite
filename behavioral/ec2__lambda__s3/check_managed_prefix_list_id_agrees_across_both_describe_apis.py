"""managed-prefix-list-id-agrees-across-both-describe-apis."""

from __future__ import annotations

import time
import sys


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "managed-prefix-list-id-agrees-across-both-describe-apis"
GROUP = "reference-identity"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, prefix-findable resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Both describe APIs agree on the S3 prefix list's id and name, but project different fields:
    DescribeManagedPrefixLists has owner and state but no CIDRs; DescribePrefixLists the reverse.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeManagedPrefixLists.html
    """
    ec2 = ctx.client("ec2")
    name = f"com.amazonaws.{ctx.region}.s3"

    managed = ec2.describe_managed_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": [name]}])["PrefixLists"]
    assert len(managed) == 1, (
        f"describe_managed_prefix_lists returned {managed!r} for {name!r}, expected exactly one"
    )
    m = managed[0]
    legacy = ec2.describe_prefix_lists(
        Filters=[{"Name": "prefix-list-name", "Values": [name]}])["PrefixLists"]
    assert len(legacy) == 1, (
        f"describe_prefix_lists returned {legacy!r} for {name!r}, expected exactly one"
    )
    lg = legacy[0]

    assert m["PrefixListId"] == lg["PrefixListId"], (
        f"the two APIs disagree on the id of {name!r}: managed says {m['PrefixListId']!r}, legacy "
        f"says {lg['PrefixListId']!r} — a security-group rule authorized against one and read back "
        f"through the other would not resolve"
    )
    assert m["PrefixListName"] == lg["PrefixListName"] == name, (
        f"the two APIs disagree on the name: {m['PrefixListName']!r} vs {lg['PrefixListName']!r}"
    )

    # The managed view owns the lifecycle facts. `OwnerId` is the literal string "AWS", not an
    # account id, which is what marks the list as service-managed rather than customer-managed.
    assert m["OwnerId"] == "AWS", (
        f"the S3 prefix list reports OwnerId {m['OwnerId']!r}; an AWS-managed list is owned by the "
        f"literal 'AWS' and is not modifiable by the account"
    )
    assert m["State"] == "create-complete", (
        f"the S3 prefix list reports State {m['State']!r}, expected 'create-complete'"
    )
    assert m["AddressFamily"] == "IPv4", (
        f"the S3 prefix list reports AddressFamily {m['AddressFamily']!r}, expected 'IPv4'"
    )
    assert m["PrefixListArn"] == f"arn:aws:ec2:{ctx.region}:aws:prefix-list/{m['PrefixListId']}", (
        f"the ARN reads {m['PrefixListArn']!r}; an AWS-managed list's ARN carries the literal "
        f"account segment 'aws', not the caller's account id"
    )

    # The older DescribePrefixLists view owns the addresses, and ONLY the addresses.
    assert lg["Cidrs"], (
        f"describe_prefix_lists must report the list's CIDR set; it returned {lg!r}. This is the "
        f"only API that does, and it is what a route created from the list resolves to"
    )
    assert all("/" in c for c in lg["Cidrs"]), (
        f"every entry must be a CIDR block, got {lg['Cidrs']!r}"
    )
    assert "OwnerId" not in lg and "State" not in lg, (
        f"the legacy projection must NOT carry the managed view's lifecycle fields; it returned "
        f"keys {sorted(lg)!r}. An emulator that returns one merged shape for both calls has "
        f"invented a response neither API produces"
    )
    assert "Cidrs" not in m, (
        f"the managed projection must NOT carry addresses; it returned keys {sorted(m)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
