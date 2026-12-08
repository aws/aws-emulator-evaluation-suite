"""cache-parameter-group-describe-echoes-create-members."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-parameter-group-describe-echoes-create-members"
GROUP = "representation"
SERVICES = ["elasticache"]

_FAMILIES = ("valkey8", "memcached1.6")


def _drop(fn, *gone: str):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _tags_until(ec, arn: str, want: dict, budget_s: float) -> dict:
    """Poll ListTagsForResource until it holds every pair in ``want``; return the last tag map."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        seen = {t["Key"]: t["Value"] for t in ec.list_tags_for_resource(ResourceName=arn)["TagList"]}
        if all(seen.get(k) == v for k, v in want.items()):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tags on the parameter group never reached {want!r}; last {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeCacheParameterGroups returns, for groups of two engine families, the name, family
    and description each create set, an ARN naming the group, and the tags passed at create.
    """
    ec = ctx.client("elasticache")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left / 4))

    made = []
    for family in _FAMILIES:
        name = ctx.unique_name("sim2real-pgrel-")
        description = f"Holds the {family} settings: spaces, commas & dots stay as written."
        label = f"family-{family.replace('.', '-')}"
        created = ec.create_cache_parameter_group(
            CacheParameterGroupName=name,
            CacheParameterGroupFamily=family,
            Description=description,
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "variant", "Value": label}],
        )["CacheParameterGroup"]
        ctx.on_cleanup(
            _drop(lambda n=name: ec.delete_cache_parameter_group(CacheParameterGroupName=n),
                  "CacheParameterGroupNotFound")
        )
        arn_shape = rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:{ctx.account}:parametergroup:{re.escape(name)}"
        assert re.fullmatch(arn_shape, created.get("ARN", "")), (
            f"create returned ARN {created.get('ARN')!r}, expected the shape {arn_shape!r}"
        )
        made.append((name, family, description, label, created["ARN"]))

    for name, family, description, label, arn in made:
        listed = ec.describe_cache_parameter_groups(CacheParameterGroupName=name)["CacheParameterGroups"]
        assert len(listed) == 1, f"describing {name!r} by name returned {len(listed)} groups: {listed!r}"
        group = listed[0]
        assert group["CacheParameterGroupName"] == name, (
            f"name read back as {group['CacheParameterGroupName']!r}, created as {name!r}"
        )
        assert group["CacheParameterGroupFamily"] == family, (
            f"family read back as {group['CacheParameterGroupFamily']!r}, created as {family!r}"
        )
        assert group["Description"] == description, (
            f"description read back as {group['Description']!r}, created as {description!r}"
        )
        assert group["ARN"] == arn, f"describe ARN {group['ARN']!r} differs from the one create returned"
        assert group.get("IsGlobal") is False, f"a group the caller created reads IsGlobal={group.get('IsGlobal')!r}"

        seen = _tags_until(ec, arn, {"sim2real": CHECK, "variant": label}, budget)
        assert set(seen) == {"sim2real", "variant"}, f"the group carries tags {seen!r}, beyond the two set"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
