"""tag-resources-unknown-ip-group-arn-rejected-beside-applied-entry."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-unknown-ip-group-arn-rejected-beside-applied-entry"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "workspaces"]

_ABSENT = "The specified Ip Group could not be found."


def _teardown(undo, *gone_codes: str):
    """Wrap ``undo`` so a failed delete raises unless AWS says it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _tags_reach(ctx, ws, gid: str, want: dict, after: str) -> None:
    """Poll WorkSpaces DescribeTags until the group's tags equal ``want``; raise quoting the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        have = {t["Key"]: t["Value"] for t in ws.describe_tags(ResourceId=gid)["TagList"]}
        if have == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeTags after {after} read {have!r}, expected {want!r}")
        time.sleep(2)


def _unthrottled(call) -> dict:
    """FailedResourcesMap of ``call()``, re-sent (idempotent) while an entry reports throttling."""
    for attempt in range(5):
        failed = call().get("FailedResourcesMap", {})
        if not any(e.get("ErrorCode") == "ThrottlingException" for e in failed.values()):
            return failed
        time.sleep(2.0 * 2**attempt)
    raise AssertionError(f"every attempt had a throttled entry; last FailedResourcesMap {failed!r}")


def _only_failure(failed: dict, arn: str, op: str) -> dict:
    """The single FailedResourcesMap entry, which must be keyed by ``arn``."""
    assert list(failed) == [arn], f"{op} reported failures for {sorted(failed)!r}, expected only the unknown ARN"
    return failed[arn]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResources and UntagResources on an existing and a never-created IP group ARN apply to the
    existing group, as WorkSpaces DescribeTags reads it, and fail only the unknown ARN with
    ResourceNotFoundException in FailedResourcesMap.
    """
    ws = ctx.client("workspaces")
    rgt = ctx.client("resourcegroupstaggingapi")
    sts = ctx.client("sts")

    name = ctx.unique_name("sim2real-xsvc-ipg-")
    gid = ws.create_ip_group(
        GroupName=name, GroupDesc="sim2real tag write-through", Tags=[{"Key": "sim2real", "Value": name}]
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=gid: ws.delete_ip_group(GroupId=g), "ResourceNotFoundException"))

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/"
    real_arn = prefix + gid
    # A well-formed group id no IP group carries: real ids are service-minted.
    ghost_id = "wsipg-0sim2real0unknown"
    assert ghost_id != gid, "the generated unknown id collided with the real group's id"
    ghost_arn = prefix + ghost_id

    key, value = "sim2real-route", ctx.unique_name("rt-")
    tagged = _unthrottled(lambda: rgt.tag_resources(ResourceARNList=[real_arn, ghost_arn], Tags={key: value}))
    entry = _only_failure(tagged, ghost_arn, "TagResources")
    got = (entry.get("StatusCode"), entry.get("ErrorCode"), entry.get("ErrorMessage"))
    assert got == (400, "ResourceNotFoundException", _ABSENT), f"TagResources failure for the unknown ARN was {got!r}"

    _tags_reach(ctx, ws, gid, {"sim2real": name, key: value}, "TagResources")

    untagged = _unthrottled(lambda: rgt.untag_resources(ResourceARNList=[real_arn, ghost_arn], TagKeys=[key]))
    entry = _only_failure(untagged, ghost_arn, "UntagResources")
    got = (entry.get("StatusCode"), entry.get("ErrorCode"), entry.get("ErrorMessage"))
    assert got == (400, "ResourceNotFoundException", _ABSENT), f"UntagResources failure for the unknown ARN was {got!r}"

    _tags_reach(ctx, ws, gid, {"sim2real": name}, "UntagResources")

    try:
        ws.describe_tags(ResourceId=ghost_id)
    except ClientError as exc:
        direct = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError("DescribeTags on the never-created group id answered without an error")
    assert direct == ("ResourceNotFoundException", _ABSENT), f"DescribeTags on the unknown id answered {direct!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
