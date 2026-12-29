"""tag-resources-on-an-absent-memorydb-arn-rejected-beside-a-tagged-one."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-on-an-absent-memorydb-arn-rejected-beside-a-tagged-one"
GROUP = "tag-discovery"
SERVICES = ["memorydb", "resourcegroupstaggingapi"]

_FAMILY = "memorydb_redis7"
_KEY = "sim2real-applied"


def _teardown(undo, *not_found: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _tags_of(mdb, arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in mdb.list_tags(ResourceArn=arn)["TagList"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The tagging API's TagResources tags a MemoryDB parameter group through MemoryDB, and in the
    same request reports a parameter group ARN that names no group in FailedResourcesMap.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    mdb = ctx.client("memorydb")
    rgt = ctx.client("resourcegroupstaggingapi")

    live = ctx.unique_name("sim2real-xsvc-pg-")
    made = mdb.create_parameter_group(
        ParameterGroupName=live, Family=_FAMILY, Description="sim2real tagged through the API",
        Tags=[{"Key": "sim2real", "Value": CHECK}])["ParameterGroup"]
    ctx.on_cleanup(_teardown(lambda n=live: mdb.delete_parameter_group(ParameterGroupName=n),
                             "ParameterGroupNotFoundFault"))
    live_arn = made["ARN"]
    absent = ctx.unique_name("sim2real-xsvc-none-")
    absent_arn = f"arn:aws:memorydb:{ctx.region}:{ctx.account}:parametergroup/{absent}"
    value = ctx.unique_name("v-")

    answer = rgt.tag_resources(ResourceARNList=[live_arn, absent_arn], Tags={_KEY: value})
    failed = answer.get("FailedResourcesMap", {})
    assert set(failed) == {absent_arn}, (
        f"FailedResourcesMap named {sorted(failed)!r}, expected only the absent group's ARN")
    entry = failed[absent_arn]
    assert entry.get("ErrorCode") == "ParameterGroupNotFoundFault", (
        f"the absent group's entry carries {entry!r}")
    assert entry.get("StatusCode") == 400, f"the absent group's entry carries {entry!r}"
    assert entry.get("ErrorMessage") == f"{absent} is not present", (
        f"the absent group's entry carries {entry!r}")

    # The entry that succeeded landed on the group, read back through MemoryDB itself.
    deadline = time.monotonic() + 60.0
    seen = _tags_of(mdb, live_arn)
    while seen.get(_KEY) != value and time.monotonic() < deadline:
        time.sleep(2.0)
        seen = _tags_of(mdb, live_arn)
    assert seen.get(_KEY) == value, f"the live group carries {seen!r}, expected {_KEY}={value!r}"

    # Nothing was created under the absent name.
    try:
        mdb.describe_parameter_groups(ParameterGroupName=absent)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
    else:
        raise AssertionError("a parameter group exists under the name that was only tagged")
    assert code == "ParameterGroupNotFoundFault", f"reading the absent group gave {code!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
