"""tag-count-past-fifty-per-resource-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-count-past-fifty-per-resource-rejected"
GROUP = "tagging"
SERVICES = ["memorydb"]

# The guide's Tag restrictions fix 50 tags per resource; Service Quotas lists no adjustable MemoryDB tag quota.
_LIMIT = 50
_OVER = "You have exceeded the number of tags per resource."


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _converged(read, want, ctx):
    """Poll ``read()`` until it equals ``want`` or a bounded deadline passes; return the last value."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 120.0))
    while True:
        seen = read()
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _tag_map(mdb, arn: str) -> dict:
    return {t["Key"]: t.get("Value") for t in mdb.list_tags(ResourceArn=arn)["TagList"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resource holds at most 50 tags, a fixed tag restriction: 50 are accepted, a create or TagResource
    leaving 51 is refused with TagQuotaPerResourceExceeded and changes nothing, an overwrite at 50 succeeds.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/tagging-resources.html
    """
    mdb = ctx.client("memorydb")
    full = [{"Key": "sim2real", "Value": CHECK}] + [
        {"Key": f"team-{n:02d}", "Value": f"value-{n}"} for n in range(1, _LIMIT)
    ]
    assert len(full) == _LIMIT
    expected = {t["Key"]: t["Value"] for t in full}

    over = ctx.unique_name("sim2real-mdb-tags-over-").lower()
    ctx.on_cleanup(_teardown(lambda: mdb.delete_parameter_group(ParameterGroupName=over),
                             "ParameterGroupNotFoundFault"))
    got = _refusal(lambda: mdb.create_parameter_group(
        ParameterGroupName=over, Family="memorydb_valkey7", Description="tag limit",
        Tags=full + [{"Key": "one-more", "Value": "x"}]))
    assert got == ("TagQuotaPerResourceExceeded", _OVER), f"a create with 51 tags gave {got!r}"
    got = _refusal(lambda: mdb.describe_parameter_groups(ParameterGroupName=over))
    assert got == ("ParameterGroupNotFoundFault", "Parameter Group not found."), (
        f"the refused group exists, or its read gave {got!r}")

    name = ctx.unique_name("sim2real-mdb-tags-").lower()
    group = mdb.create_parameter_group(ParameterGroupName=name, Family="memorydb_valkey7",
                                       Description="tag limit", Tags=full)["ParameterGroup"]
    ctx.on_cleanup(_teardown(lambda: mdb.delete_parameter_group(ParameterGroupName=name),
                             "ParameterGroupNotFoundFault"))
    arn = group["ARN"]
    shape = rf"arn:[^:]+:memorydb:{re.escape(ctx.region)}:{re.escape(ctx.account)}:parametergroup/{re.escape(name)}"
    assert re.fullmatch(shape, arn), f"the group's ARN has the shape {arn.split(':')[2:4]!r}"
    listed = _converged(lambda: _tag_map(mdb, arn), expected, ctx)
    assert listed == expected, f"a create with exactly 50 tags read back {listed!r}"

    got = _refusal(lambda: mdb.tag_resource(ResourceArn=arn, Tags=[{"Key": "one-more", "Value": "x"}]))
    assert got == ("TagQuotaPerResourceExceeded", _OVER), f"a 51st tag gave {got!r}"
    after = _tag_map(mdb, arn)
    assert after == expected, f"the refused TagResource changed the tags: {sorted(set(after) ^ set(expected))!r}"

    merged = mdb.tag_resource(ResourceArn=arn, Tags=[{"Key": "team-01", "Value": "replaced"}])["TagList"]
    expected["team-01"] = "replaced"
    assert {t["Key"]: t.get("Value") for t in merged} == expected, (
        f"overwriting a key at the limit returned {len(merged)} tags")
    listed = _converged(lambda: _tag_map(mdb, arn), expected, ctx)
    assert listed == expected, f"ListTags after the overwrite differs from the merged set: {listed!r}"

    mdb.untag_resource(ResourceArn=arn, TagKeys=["team-02"])
    del expected["team-02"]
    mdb.tag_resource(ResourceArn=arn, Tags=[{"Key": "one-more", "Value": "x"}])
    expected["one-more"] = "x"
    listed = _converged(lambda: _tag_map(mdb, arn), expected, ctx)
    assert listed == expected, f"a tag added after freeing a slot is not listed as expected: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
