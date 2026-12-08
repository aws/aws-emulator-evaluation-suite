"""deploy-vod-asset-missing-packaging-group-rejected-and-rolled-back."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-vod-asset-missing-packaging-group-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "mediapackage-vod"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the source, the template, then run(). ----

_MANIFEST = "main"
_NOT_FOUND = "Asset with id={} not found"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket):
    """Remove every object, then the bucket; a missing bucket is already gone."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _encode_clip(workdir):
    """A short non-fragmented H.264 MP4 rendered from ffmpeg's test pattern; returns its bytes."""
    path = os.path.join(workdir, "clip.mp4")
    proc = subprocess.run(
        ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
         "-i", "testsrc2=size=320x180:rate=25:duration=6", "-an", "-c:v", "libx264",
         "-pix_fmt", "yuv420p", "-g", "50", "-profile:v", "main", path],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, f"ffmpeg exited {proc.returncode}: {proc.stderr[-400:]!r}"
    with open(path, "rb") as fh:
        return fh.read()


def _stage_source(ctx, s3, iam, name):
    """A tagged bucket holding clip.mp4 and a .smil naming it, and a role MediaPackage may assume.

    Returns ``(smil_arn, role_arn)``; both teardowns are registered right after their creates.
    """
    bucket = name
    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "mediapackage.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": name}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    reader = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{bucket_arn}/*"},
        {"Effect": "Allow",
         "Action": ["s3:GetBucketLocation", "s3:GetBucketRequestPayment", "s3:ListBucket"],
         "Resource": bucket_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="read-vod-source",
                        PolicyDocument=json.dumps(reader))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-vod-source"),
        "NoSuchEntity"))

    with tempfile.TemporaryDirectory() as workdir:
        clip = _encode_clip(workdir)
    smil = ('<?xml version="1.0" encoding="utf-8"?>\n<smil><body><switch>'
            '<video src="clip.mp4"/></switch></body></smil>\n')
    s3.put_object(Bucket=bucket, Key="vod/clip.mp4", Body=clip)
    s3.put_object(Bucket=bucket, Key="vod/title.smil", Body=smil.encode())
    return f"{bucket_arn}/vod/title.smil", role["Arn"]


def _template(group_id, config_id, asset_id, smil_arn, role_arn, asset_group=None):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {"Type": "AWS::MediaPackage::PackagingGroup",
                      "Properties": {"Id": group_id}},
            "Hls": {"Type": "AWS::MediaPackage::PackagingConfiguration", "Properties": {
                "Id": config_id,
                "PackagingGroupId": {"Ref": "Group"},
                "HlsPackage": {"HlsManifests": [{"ManifestName": _MANIFEST}],
                               "SegmentDurationSeconds": 2},
            }},
            "Title": {"Type": "AWS::MediaPackage::Asset", "DependsOn": "Hls", "Properties": {
                "Id": asset_id,
                "PackagingGroupId": asset_group or {"Ref": "Group"},
                "SourceArn": smil_arn,
                "SourceRoleArn": role_arn,
                "Tags": [{"Key": "title-kind", "Value": "pattern"}],
            }},
        },
        "Outputs": {
            "TitleRef": {"Value": {"Ref": "Title"}},
            "TitleArn": {"Value": {"Fn::GetAtt": ["Title", "Arn"]}},
            "TitleCreatedAt": {"Value": {"Fn::GetAtt": ["Title", "CreatedAt"]}},
        },
    })


def _deploy(ctx, cf, name, template, attempts=5):
    """Create the stack; a fresh role MediaPackage cannot assume yet is retried on a new stack.

    Returns ``(stack_id, status, failed reasons)`` of the last attempt.
    """
    for attempt in range(attempts):
        stack_id = create_stack(ctx, cf, f"{name}-s{attempt}", template)
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in stack_events(cf, stack_id) if e["ResourceStatus"] == "CREATE_FAILED"]
        # IAM exposes no propagation condition: the asset handler's refusal of a just-made role
        # is the only signal, so it alone is retried, with backoff and a bound.
        if status == "CREATE_COMPLETE" or not _role_not_ready(failed):
            return stack_id, status, failed
        delete_stack(cf, stack_id)
        time.sleep(min(4 * 2 ** attempt, 30))
    return stack_id, status, failed


_UNREADY_ROLE = re.compile(
    r"^Resource handler returned message: \"Error occurred during operation "
    r"'AWS::MediaPackage::Asset'\.\" \(RequestToken: [0-9a-f-]+, "
    r"HandlerErrorCode: GeneralServiceException\)$"
)


def _role_not_ready(failed):
    """Only the asset refused, with the handler's generic answer to a role it cannot assume yet."""
    return ([lid for lid, _ in failed] == ["Title"]
            and _UNREADY_ROLE.match(failed[0][1] or "") is not None)


def _playable(vod, asset_id, config_id, timeout_s=600.0):
    """Poll DescribeAsset until the configuration's endpoint is PLAYABLE; FAILED stops at once."""
    deadline = time.monotonic() + timeout_s
    while True:
        endpoints = vod.describe_asset(Id=asset_id)["EgressEndpoints"]
        mine = [e for e in endpoints if e["PackagingConfigurationId"] == config_id]
        status = mine[0].get("Status") if mine else None
        if status == "PLAYABLE":
            return mine[0]
        assert status != "FAILED", f"ingest ended FAILED: {endpoints!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint not PLAYABLE after {timeout_s:.0f}s: {endpoints!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation VOD asset naming a packaging group that does not exist fails and rolls back.

    The asset handler refuses it; the rollback deletes the stack's own group and configuration and
    no asset with its id exists, while the template whose asset names its own group deploys.
    """
    require_tools("ffmpeg")
    cf = ctx.client("cloudformation")
    vod = ctx.client("mediapackage-vod")
    name = ctx.unique_name("sim2real-cfnvodnopg-")
    smil_arn, role_arn = _stage_source(ctx, ctx.client("s3"), ctx.client("iam"), name)

    # Control first: it also proves MediaPackage can assume the role before the refused deploy.
    good = f"{name}-ok"
    good_id, status, failed = _deploy(
        ctx, cf, good, _template(f"{good}-pg", f"{good}-hls", f"{good}-title", smil_arn, role_arn))
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}: {failed!r}"
    control = vod.describe_asset(Id=f"{good}-title")
    assert (control["Id"], control["PackagingGroupId"]) == (f"{good}-title", f"{good}-pg"), (
        f"control asset reads {control['Id']!r} in group {control['PackagingGroupId']!r}"
    )
    # The control asset is ingested to the end before anything it reads from is torn down.
    _playable(vod, f"{good}-title", f"{good}-hls")

    bad = f"{name}-bad"
    missing = f"{bad}-absent-pg"
    bad_asset = f"{bad}-title"
    bad_id = create_stack(ctx, cf, bad, _template(f"{bad}-pg", f"{bad}-hls", bad_asset,
                                                  smil_arn, role_arn, asset_group=missing))
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    events = stack_events(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"stack naming a missing group ended {status!r}: "
        f"{[(e['LogicalResourceId'], e['ResourceStatus']) for e in events]!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(events, "Title"), ctx.account)
    want = (f"Resource of type 'AWS::MediaPackage::PackagingGroup' with identifier '{missing}' "
            "was not found.", "NotFound")
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    failed_ids = sorted(e["LogicalResourceId"] for e in events
                        if e["ResourceStatus"] == "CREATE_FAILED")
    assert failed_ids == ["Title"], f"CREATE_FAILED rows for {failed_ids!r}"
    # The stack's own group and configuration were created before the asset and rolled back.
    for logical in ("Group", "Hls"):
        seen = [e["ResourceStatus"] for e in events if e["LogicalResourceId"] == logical
                and e["ResourceStatus"] in ("CREATE_COMPLETE", "DELETE_COMPLETE")]
        assert seen == ["CREATE_COMPLETE", "DELETE_COMPLETE"], f"{logical} went {seen!r}"
    expect_error(lambda: vod.describe_packaging_configuration(Id=f"{bad}-hls"),
                 "NotFoundException", f"PackagingConfig with id={bad}-hls not found")
    expect_error(lambda: vod.describe_packaging_group(Id=f"{bad}-pg"),
                 "NotFoundException", f"PackagingGroup with id={bad}-pg not found")

    listed = [a["Id"] for a in paginate(vod, "list_assets", "Assets") if a["Id"] == bad_asset]
    assert listed == [], f"the refused asset is listed: {listed!r}"
    expect_error(lambda: vod.describe_asset(Id=bad_asset),
                 "NotFoundException", _NOT_FOUND.format(bad_asset))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
