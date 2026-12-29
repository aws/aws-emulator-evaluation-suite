"""tagging-api-tags-ip-group-visible-to-workspaces-describe-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tagging-api-tags-ip-group-visible-to-workspaces-describe-tags"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "workspaces"]

_STAGE = "sim2real-stage"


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


def _batch(call, arns: list[str], **kwargs) -> dict:
    """Run a tagging batch, resending only entries the per-entry result reports throttled, at
    most five times; returns the failures left."""
    failed, pending = {}, list(arns)
    for attempt in range(5):
        failed.update(call(ResourceARNList=pending, **kwargs)["FailedResourcesMap"])
        pending = [a for a, e in failed.items() if e.get("ErrorCode") == "ThrottlingException"]
        if not pending:
            return failed
        for a in pending:
            del failed[a]
        time.sleep(2 ** attempt)
    raise AssertionError(f"the tagging batch stayed throttled for {pending!r}")


def _tagged_arns(rgt, value: str) -> set[str]:
    """ARNs of IP groups the tagging API lists under ``_STAGE`` = ``value``, paged to the end."""
    arns, token = set(), ""
    while True:
        page = rgt.get_resources(TagFilters=[{"Key": _STAGE, "Values": [value]}],
                                 ResourceTypeFilters=["workspaces:workspaceipgroup"],
                                 PaginationToken=token)
        arns |= {m["ResourceARN"] for m in page["ResourceTagMappingList"]}
        token = page.get("PaginationToken", "")
        if not token:
            return arns


def _until(ctx, observe, label: str):
    """Poll ``observe()`` until it returns something truthy, bounded by the check's budget."""
    deadline = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 900.0) - 60))
    delay = 1.0
    while True:
        got = observe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} was not observed before the deadline")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tag written to a WorkSpaces IP group through TagResources is read back by WorkSpaces
    DescribeTags and found by GetResources, and UntagResources removes it from both views.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    Reference: https://docs.aws.amazon.com/workspaces/latest/api/API_DescribeTags.html
    """
    ws = ctx.client("workspaces")
    rgt = ctx.client("resourcegroupstaggingapi")

    gid = ws.create_ip_group(GroupName=ctx.unique_name("sim2real-rgt-ipg-"),
                             GroupDesc="sim2real tagging api",
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ws.delete_ip_group(GroupId=gid), "ResourceNotFoundException"))
    assert gid.startswith("wsipg-"), f"CreateIpGroup returned an id of unexpected form {gid!r}"
    arn = f"arn:aws:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/{gid}"
    stage = ctx.unique_name("v-")

    failed = _batch(rgt.tag_resources, [arn], Tags={_STAGE: stage})
    assert failed == {}, f"TagResources should tag the IP group; it reported failures {failed!r}"

    seen = {t["Key"]: t["Value"] for t in ws.describe_tags(ResourceId=gid)["TagList"]}
    assert seen == {"sim2real": CHECK, _STAGE: stage}, (
        f"WorkSpaces DescribeTags should read the tag the tagging API wrote; got {sorted(seen)!r}")

    listed = _until(ctx, lambda: _tagged_arns(rgt, stage), "the IP group in GetResources")
    assert listed == {arn}, f"GetResources under the unique tag value should list only {gid}"

    failed = _batch(rgt.untag_resources, [arn], TagKeys=[_STAGE])
    assert failed == {}, f"UntagResources should untag the IP group; it reported {failed!r}"
    after = {t["Key"]: t["Value"] for t in ws.describe_tags(ResourceId=gid)["TagList"]}
    assert after == {"sim2real": CHECK}, (
        f"DescribeTags should no longer read the removed key; got {sorted(after)!r}")
    _until(ctx, lambda: not _tagged_arns(rgt, stage), "the IP group leaving GetResources")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
