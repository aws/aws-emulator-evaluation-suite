"""add-tags-fresh-keys-listed-with-their-values."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-fresh-keys-listed-with-their-values"
GROUP = "tags"
SERVICES = ["elasticache"]

_ARN = r"arn:aws[a-z-]*:elasticache:{region}:{account}:subnetgroup:{name}"


def _gone_ok(undo, *absent_codes):
    """A cleanup that runs ``undo`` and raises on every error but the named not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _pairs(tag_list):
    return {t["Key"]: t["Value"] for t in tag_list}


def _listed_until(ec, arn, want, budget_s=60.0):
    """ListTagsForResource polled until it equals ``want``; raises quoting the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _pairs(ec.list_tags_for_resource(ResourceName=arn)["TagList"])
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTagsForResource answered {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddTagsToResource with fresh keys on a cache subnet group keeps the creation tags and adds
    each new key with its own value, as ListTagsForResource and the add's own answer both show.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Tagging-Resources.html
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    name = ctx.unique_name("sim2real-sng-")
    at_create = {"sim2real": CHECK, "tier": "cache"}

    made = ec.create_cache_subnet_group(
        CacheSubnetGroupName=name,
        CacheSubnetGroupDescription="sim2real tag listing",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": k, "Value": v} for k, v in at_create.items()],
    )
    ctx.on_cleanup(_gone_ok(lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=name),
                            "CacheSubnetGroupNotFoundFault"))
    arn = made["CacheSubnetGroup"]["ARN"]
    assert re.fullmatch(_ARN.format(region=ctx.region, account=ctx.account, name=name), arn), (
        f"CreateCacheSubnetGroup returned an ARN of unexpected shape: {arn!r}"
    )
    _listed_until(ec, arn, at_create)

    fresh = {"cost-center": "cc-0042", "owner-team": "platform", "stage": "qa"}
    answer = ec.add_tags_to_resource(
        ResourceName=arn, Tags=[{"Key": k, "Value": v} for k, v in fresh.items()]
    )
    union = {**at_create, **fresh}
    assert _pairs(answer["TagList"]) == union, (
        f"AddTagsToResource answered {_pairs(answer['TagList'])!r}, expected {union!r}"
    )

    listed = _listed_until(ec, arn, union)
    missing = {k: v for k, v in fresh.items() if listed.get(k) != v}
    assert not missing, f"fresh keys not listed with their values: {missing!r} in {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
