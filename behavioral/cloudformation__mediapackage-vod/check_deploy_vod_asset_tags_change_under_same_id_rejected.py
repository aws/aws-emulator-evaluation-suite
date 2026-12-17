"""deploy-vod-asset-tags-change-under-same-id-rejected."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-vod-asset-tags-change-under-same-id-rejected"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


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

_MANIFEST = "title"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    for obj in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _render_mp4(workdir):
    """Four seconds of an ffmpeg colour-bar pattern as a progressive H.264 MP4."""
    target = os.path.join(workdir, "bars.mp4")
    done = subprocess.run(
        ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-f", "lavfi",
         "-i", "smptebars=size=256x144:rate=24:duration=4", "-c:v", "libx264",
         "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-g", "48", "-an",
         "-movflags", "+faststart", target],
        capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, f"ffmpeg failed ({done.returncode}): {done.stderr[-400:]!r}"
    with open(target, "rb") as fh:
        return fh.read()


def _source(ctx, s3, iam, name):
    """The check's own bucket with an MP4 and a SMIL manifest naming it, and a reader role.

    Returns ``(smil_arn, role_arn)``. Each teardown is registered as soon as its create returns.
    """
    bucket = name.lower()
    # us-east-1 is the one Region where S3 refuses a LocationConstraint on CreateBucket.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "mediapackage.amazonaws.com"}}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": [f"{bucket_arn}/*"]},
        {"Effect": "Allow", "Resource": [bucket_arn],
         "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetBucketRequestPayment"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="source-read", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="source-read"), "NoSuchEntity"))
    with tempfile.TemporaryDirectory() as workdir:
        video = _render_mp4(workdir)
    s3.put_object(Bucket=bucket, Key="src/bars.mp4", Body=video)
    manifest = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<smil xmlns="http://www.w3.org/2001/SMIL20/Language"><body><switch>'
                '<video src="bars.mp4" systemBitrate="200000"/>'
                '</switch></body></smil>\n')
    s3.put_object(Bucket=bucket, Key="src/bars.smil", Body=manifest.encode())
    return f"{bucket_arn}/src/bars.smil", role_arn


def _template(group_id, config_id, asset=None):
    """Group and HLS configuration; ``asset`` is ``(id, tier, smil_arn, role_arn)`` or None."""
    resources = {
        "Group": {"Type": "AWS::MediaPackage::PackagingGroup", "Properties": {"Id": group_id}},
        "Hls": {"Type": "AWS::MediaPackage::PackagingConfiguration", "Properties": {
            "Id": config_id, "PackagingGroupId": {"Ref": "Group"},
            "HlsPackage": {"HlsManifests": [{"ManifestName": _MANIFEST}]}}},
    }
    outputs = {}
    if asset is not None:
        asset_id, tier, smil_arn, role_arn = asset
        resources["Clip"] = {"Type": "AWS::MediaPackage::Asset", "DependsOn": "Hls",
                             "Properties": {
                                 "Id": asset_id, "PackagingGroupId": {"Ref": "Group"},
                                 "SourceArn": smil_arn, "SourceRoleArn": role_arn,
                                 "Tags": [{"Key": "clip-tier", "Value": tier}]}}
        outputs = {"ClipRef": {"Value": {"Ref": "Clip"}},
                   "ClipCreatedAt": {"Value": {"Fn::GetAtt": ["Clip", "CreatedAt"]}}}
    body = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if outputs:
        body["Outputs"] = outputs
    return json.dumps(body)


def _add_asset(cf, stack_id, template, attempts=5):
    """Update the stack to add the asset; only a refused asset create is retried, bounded.

    A role made moments ago may not be assumable by MediaPackage yet and IAM reports no
    propagation state, so the add is re-sent with backoff while only the asset fails it.
    """
    for attempt in range(attempts):
        cf.update_stack(StackName=stack_id, TemplateBody=template)
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        if status == "UPDATE_COMPLETE":
            return status
        failed = sorted({e["LogicalResourceId"] for e in stack_events(cf, stack_id)
                         if e["ResourceStatus"] == "CREATE_FAILED"})
        if status != "UPDATE_ROLLBACK_COMPLETE" or failed != ["Clip"]:
            return status
        time.sleep(min(4 * 2 ** attempt, 30))
    return status


def _playable(vod, asset_id, config_id, timeout_s=600.0):
    """Poll DescribeAsset until the HLS egress endpoint reports PLAYABLE; return the asset."""
    deadline = time.monotonic() + timeout_s
    while True:
        asset = vod.describe_asset(Id=asset_id)
        states = {e["PackagingConfigurationId"]: e.get("Status") for e in asset["EgressEndpoints"]}
        if states.get(config_id) == "PLAYABLE":
            return asset
        assert states.get(config_id) != "FAILED", f"ingest of {asset_id} failed: {states!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"{asset_id} not PLAYABLE after {timeout_s:.0f}s: {states!r}")
        time.sleep(2)


def _change_set(cf, stack_id, template, name):
    """An UPDATE change set for ``template``, described until it settles; ``(id, changes)``."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName=name,
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    described = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                      lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set ended {described['Status']!r}: {described.get('StatusReason')!r}"
    )
    return cs_id, [c["ResourceChange"] for c in described["Changes"]]


def _plan(changes):
    """``(logical id, action, replacement, sorted (property, recreation))`` per change."""
    return [(c["LogicalResourceId"], c["Action"], c.get("Replacement"),
             sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                    for d in c["Details"])) for c in changes]


def _own_tags(asset):
    return {k: v for k, v in asset.get("Tags", {}).items() if k != "sim2real"}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """New Tags on a stack's VOD asset require replacement, so under the same Id the update fails.

    The asset keeps its tags and creation time; the same tags with a new Id replace it, and the
    old Id then answers NotFoundException.
    """
    require_tools("ffmpeg")
    cf = ctx.client("cloudformation")
    vod = ctx.client("mediapackage-vod")
    name = ctx.unique_name("sim2real-xsvc-vodtags-")
    group_id, config_id = f"{name}-grp", f"{name}-hls"
    first_id, second_id = f"{name}-a", f"{name}-b"
    smil_arn, role_arn = _source(ctx, ctx.client("s3"), ctx.client("iam"), name)

    stack_id = create_stack(ctx, cf, name, _template(group_id, config_id))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"base stack ended {status!r}"
    original = _template(group_id, config_id, (first_id, "bronze", smil_arn, role_arn))
    status = _add_asset(cf, stack_id, original)
    assert status == "UPDATE_COMPLETE", (
        f"adding the asset ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = _playable(vod, first_id, config_id)
    assert _own_tags(before) == {"clip-tier": "bronze"}, f"asset tags {_own_tags(before)!r}"
    assert stack_outputs(cf, stack_id) == {"ClipRef": first_id,
                                           "ClipCreatedAt": before["CreatedAt"]}, (
        f"outputs {stack_outputs(cf, stack_id)!r}, DescribeAsset CreatedAt {before['CreatedAt']!r}"
    )

    # Tags alone: the plan replaces the asset, which its fixed Id cannot allow.
    retagged = _template(group_id, config_id, (first_id, "silver", smil_arn, role_arn))
    cs_id, changes = _change_set(cf, stack_id, retagged, "sim2real-retag")
    plan = _plan(changes)
    assert plan == [("Clip", "Modify", "True", [("Tags", "Always")])], f"retag plan {plan!r}"
    seen = len(stack_events(cf, stack_id))
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    retag_events = stack_events(cf, stack_id)[seen:]
    rows = decisive_rows(retag_events, "Clip")
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"same-Id retag ended {status!r}: {rows!r}"
    # The engine refuses the replacement before any handler runs: the asset never enters
    # UPDATE_IN_PROGRESS, its failure names its own fixed Id, and only the rollback follows.
    clip = [(e["ResourceStatus"], e.get("PhysicalResourceId")) for e in retag_events
            if e["LogicalResourceId"] == "Clip"]
    assert clip == [("UPDATE_FAILED", first_id), ("UPDATE_COMPLETE", first_id)], (
        f"asset events of the retag {[state for state, _ in clip]!r}"
    )
    reason = next(e.get("ResourceStatusReason") or "" for e in retag_events
                  if (e["LogicalResourceId"], e["ResourceStatus"]) == ("Clip", "UPDATE_FAILED"))
    assert first_id in reason, "the asset's failure reason does not name its fixed Id"
    failed = sorted({e["LogicalResourceId"] for e in retag_events
                     if e["ResourceStatus"].endswith("_FAILED")})
    assert failed == ["Clip"], f"resources failed by the retag {failed!r}"
    kept = vod.describe_asset(Id=first_id)
    assert (_own_tags(kept), kept["CreatedAt"]) == ({"clip-tier": "bronze"}, before["CreatedAt"]), (
        f"after the rejected retag the asset reads {_own_tags(kept)!r} created {kept['CreatedAt']!r}"
    )

    # Control: the same new tags with a new Id replace the asset.
    replaced = _template(group_id, config_id, (second_id, "silver", smil_arn, role_arn))
    cs_id, changes = _change_set(cf, stack_id, replaced, "sim2real-replace")
    plan = _plan(changes)
    assert plan == [("Clip", "Modify", "True", [("Id", "Always"), ("Tags", "Always")])], (
        f"replace plan {plan!r}"
    )
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"replacement ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Clip')!r}"
    )
    after = _playable(vod, second_id, config_id)
    assert (_own_tags(after), after["SourceArn"]) == ({"clip-tier": "silver"}, smil_arn), (
        f"replacement asset reads {_own_tags(after)!r} from {after['SourceArn']!r}"
    )
    until_raises(lambda: vod.describe_asset(Id=first_id))
    missing = ("NotFoundException", f"Asset with id={first_id} not found")
    expect_error(lambda: vod.describe_asset(Id=first_id), *missing)
    listed = until(lambda: sorted(a["Id"] for a in paginate(
        vod, "list_assets", "Assets", PackagingGroupId=group_id)), lambda ids: ids == [second_id])
    assert listed == [second_id], f"ListAssets for the group after replacement: {listed!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: vod.describe_asset(Id=second_id))
    missing = ("NotFoundException", f"Asset with id={second_id} not found")
    expect_error(lambda: vod.describe_asset(Id=second_id), *missing)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
