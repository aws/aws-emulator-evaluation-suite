"""resource-group-import-maps-group-and-resolves-its-member."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-group-import-maps-group-and-resolves-its-member"
GROUP = "resource-mappings"
SERVICES = ["resiliencehub"]

_BUSY = "AppVersionModel is currently being modified"
_GROUP_TAG = "sim2real-group"
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _while_unlocked(fn, attempts: int = 10):
    """Call ``fn``, waiting out the draft lock an earlier mutation of this app still holds."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            locked = err.get("Code") == "ConflictException" and _BUSY in err.get("Message", "")
            if not locked or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _poll(ctx, read, done, budget_s: float, what: str):
    """Re-read ``read()`` until ``done(value)``, within ``budget_s`` and the check's time left."""
    left = ctx.time_left()
    left = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + left
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not finish within {left:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _delete_app(ctx, rh, app_arn: str) -> None:
    """Delete the app and wait until it reads as not found."""
    rh.delete_app(appArn=app_arn, forceDelete=True)

    def gone() -> bool:
        try:
            rh.describe_app(appArn=app_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, 180.0, "the app deletion")


def _group_members(rg, group: str) -> list:
    """ARNs of every resource the group's tag query currently returns."""
    arns, token = [], None
    while True:
        kw = {"Group": group}
        if token:
            kw["NextToken"] = token
        page = rg.list_group_resources(**kw)
        arns += [r["Identifier"]["ResourceArn"] for r in page.get("Resources", [])]
        token = page.get("NextToken")
        if not token:
            return arns


def _draft_mappings(rh, app_arn: str) -> list:
    """Every resource mapping on the app's draft version."""
    found, token = [], None
    while True:
        kw = {"appArn": app_arn, "appVersion": "draft"}
        if token:
            kw["nextToken"] = token
        page = rh.list_app_version_resource_mappings(**kw)
        found += page.get("resourceMappings", [])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Importing a tag-query resource group into a draft records a ResourceGroup mapping under the
    group's name, and resolving the draft lists the bucket the group holds as a draft resource.

    Reference: https://docs.aws.amazon.com/resilience-hub/latest/APIReference/API_ImportResourcesToDraftAppVersion.html
    """
    rh = ctx.client("resiliencehub")
    rg = ctx.client("resource-groups")
    s3 = ctx.client("s3")

    group_name = ctx.unique_name("sim2real-behav-rh-rg-")
    bucket = ctx.unique_name("sim2real-behav-rh-member-").lower()
    kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": _GROUP_TAG, "Value": group_name}, {"Key": "sim2real", "Value": CHECK}]})
    query = {"ResourceTypeFilters": ["AWS::S3::Bucket"],
             "TagFilters": [{"Key": _GROUP_TAG, "Values": [group_name]}]}
    group_arn = rg.create_group(
        Name=group_name, Description="sim2real group imported into a Resilience Hub draft",
        ResourceQuery={"Type": "TAG_FILTERS_1_0", "Query": json.dumps(query)},
        Tags={"sim2real": CHECK})["Group"]["GroupArn"]
    ctx.on_cleanup(_teardown(lambda g=group_name: rg.delete_group(Group=g), "NotFoundException"))
    group_form = (rf"arn:aws[a-z-]*:resource-groups:{re.escape(ctx.region)}:{ctx.account}:"
                  rf"group/{re.escape(group_name)}")
    assert re.fullmatch(group_form, group_arn), (
        "CreateGroup returned a GroupArn not of the form "
        "arn:<partition>:resource-groups:<region>:<account>:group/<the name sent>")
    bucket_arn = f"arn:{group_arn.split(':')[1]}:s3:::{bucket}"
    # Tag-based membership is eventually consistent; import only once the group holds the bucket.
    _poll(ctx, lambda: _group_members(rg, group_name), lambda m: bucket_arn in m, 120.0,
          "the group's tag query returning the bucket")

    app_arn = rh.create_app(name=ctx.unique_name("sim2real-behav-rh-rgapp-"),
                            tags={"sim2real": CHECK})["app"]["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: _delete_app(ctx, rh, a),
                             "ResourceNotFoundException"))
    app_form = rf"arn:aws[a-z-]*:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/{_UUID}"
    assert re.fullmatch(app_form, app_arn), (
        "CreateApp returned an appArn not of the form "
        "arn:<partition>:resiliencehub:<region>:<account>:app/<id>")

    started = _while_unlocked(lambda: rh.import_resources_to_draft_app_version(
        appArn=app_arn, sourceArns=[group_arn], importStrategy="AddOnly"))
    assert started.get("sourceArns") == [group_arn], (
        f"the import names sources {started.get('sourceArns')!r}, expected the group ARN alone")
    assert started.get("status") in ("Pending", "InProgress", "Success"), (
        f"the import started in status {started.get('status')!r}")
    _poll(ctx, lambda: rh.describe_draft_app_version_resources_import_status(
        appArn=app_arn), lambda r: r.get("status") == "Success", 240.0, "the import")

    mappings = _poll(ctx, lambda: _draft_mappings(rh, app_arn),
                     lambda ms: any(m.get("mappingType") == "ResourceGroup" for m in ms), 60.0,
                     "the imported mapping appearing on the draft")
    group_maps = [m for m in mappings if m.get("mappingType") == "ResourceGroup"]
    assert len(group_maps) == 1, f"expected one ResourceGroup mapping, the draft holds {mappings!r}"
    mapped = group_maps[0]
    assert mapped.get("resourceGroupName") == group_name, (
        f"the mapping names group {mapped.get('resourceGroupName')!r}, expected {group_name!r}")
    assert mapped.get("physicalResourceId", {}).get("identifier") == group_arn, (
        f"the mapping points at {mapped.get('physicalResourceId')!r}, expected the group ARN")

    resolution = _while_unlocked(lambda: rh.resolve_app_version_resources(
        appArn=app_arn, appVersion="draft"))["resolutionId"]
    assert isinstance(resolution, str) and re.fullmatch(r"\S{1,255}", resolution), (
        "ResolveAppVersionResources returned a resolutionId outside its documented "
        "1 to 255 characters")
    _poll(ctx, lambda: rh.describe_app_version_resources_resolution_status(
        appArn=app_arn, appVersion="draft", resolutionId=resolution)["status"],
        lambda s: s == "Success", 240.0, "resource resolution")
    resources, token = [], None
    while True:
        page_kw = {"appArn": app_arn, "appVersion": "draft", "resolutionId": resolution}
        if token:
            page_kw["nextToken"] = token
        page = rh.list_app_version_resources(**page_kw)
        resources += page.get("physicalResources", [])
        token = page.get("nextToken")
        if not token:
            break
    members = [r for r in resources
               if r.get("physicalResourceId", {}).get("identifier") == bucket]
    assert len(members) == 1, (
        f"expected the group's bucket among the resolved resources once, got "
        f"{[r.get('physicalResourceId') for r in resources]!r}")
    assert members[0].get("resourceType") == "AWS::S3::Bucket", (
        f"the resolved member has type {members[0].get('resourceType')!r}, expected AWS::S3::Bucket")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
