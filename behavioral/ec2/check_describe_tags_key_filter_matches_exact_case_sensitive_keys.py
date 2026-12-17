"""describe-tags-key-filter-matches-exact-case-sensitive-keys."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-key-filter-matches-exact-case-sensitive-keys"
GROUP = "tagging"
SERVICES = ["ec2"]


def _gone(call):
    """Re-raises everything but InvalidKeyPair.NotFound, so a teardown failure surfaces."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
            raise


def _tagged_pair(ec2, name, pairs):
    made = ec2.create_key_pair(
        KeyName=name,
        TagSpecifications=[{
            "ResourceType": "key-pair",
            "Tags": [{"Key": "sim2real", "Value": CHECK}] + [{"Key": k, "Value": v} for k, v in pairs],
        }],
    )
    return made["KeyPairId"]


def _shaped(pair_id, what):
    """Asserts a KeyPairId has the documented key- plus 17 hex digits form."""
    assert re.fullmatch(r"key-[0-9a-f]{17}", str(pair_id)), (
        f"CreateKeyPair for the {what} pair returned a KeyPairId shaped {str(pair_id)[:4]!r} "
        f"of length {len(str(pair_id))}"
    )


def _rows(ec2, filters, labels):
    """Every DescribeTags row for ``filters``, as (resource label, key, value), across pages."""
    out = set()
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters):
        for t in page["Tags"]:
            out.add((labels.get(t["ResourceId"], "other"), t["Key"], t["Value"]))
    return out


def _until(ec2, filters, labels, want, what):
    """Polls until the filtered rows equal ``want``; raises quoting the last answer on timeout."""
    deadline = time.monotonic() + 60
    while True:
        got = _rows(ec2, filters, labels)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: DescribeTags returned {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DescribeTags key filter returns only the tags whose key equals a filter value, case-sensitively,
    across every resource carrying that key; several values match any of them, and a resource-id
    filter narrows the same match to one resource.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeTags.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-dtk-")
    upper, lower, longer = f"{base}-Env", f"{base}-env", f"{base}-Env-tier"

    first = _tagged_pair(ec2, f"{base}-a", [(upper, "alpha"), (lower, "bravo"), (longer, "charlie")])
    ctx.on_cleanup(lambda pid=first: _gone(lambda: ec2.delete_key_pair(KeyPairId=pid)))
    second = _tagged_pair(ec2, f"{base}-b", [(upper, "delta")])
    ctx.on_cleanup(lambda pid=second: _gone(lambda: ec2.delete_key_pair(KeyPairId=pid)))
    _shaped(first, "first")
    _shaped(second, "second")
    assert first != second, "two CreateKeyPair calls returned the same KeyPairId"
    labels = {first: "first", second: "second"}

    _until(ec2, [{"Name": "key", "Values": [upper]}], labels,
           {("first", upper, "alpha"), ("second", upper, "delta")},
           "a key filter alone")
    _until(ec2, [{"Name": "key", "Values": [upper]}, {"Name": "resource-id", "Values": [first]}], labels,
           {("first", upper, "alpha")},
           "a key filter with a resource-id filter")
    _until(ec2, [{"Name": "key", "Values": [lower]}], labels,
           {("first", lower, "bravo")},
           "a key filter differing only in case")
    _until(ec2, [{"Name": "key", "Values": [upper, lower]}, {"Name": "resource-id", "Values": [first]}],
           labels,
           {("first", upper, "alpha"), ("first", lower, "bravo")},
           "a key filter with two values")
    _until(ec2, [{"Name": "key", "Values": [longer]}], labels,
           {("first", longer, "charlie")},
           "a key filter naming the longer key")
    _until(ec2, [{"Name": "key", "Values": [f"{upper}*"]}, {"Name": "resource-id", "Values": [first]}],
           labels,
           {("first", upper, "alpha"), ("first", longer, "charlie")},
           "a key filter ending in a wildcard")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
