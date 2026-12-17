"""deploy-codepipeline-pipeline-rename-to-taken-name-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-codepipeline-pipeline-rename-to-taken-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "codepipeline"]

# ---- CloudFormation helpers. ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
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


# ---- Check-specific: the template, then run(). ----

_SOURCE_KEY = "bundle.zip"
#: A new role reaches CodePipeline within seconds to a minute; each retry is a fresh stack.
_STACK_ATTEMPTS = 4


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, s3):
    """A versioned, tagged bucket holding the S3 source archive; also the artifact store."""
    name = ctx.unique_name("sim2real-cfncp-tk-").lower().replace("_", "-")[:63]

    def drain():
        rows = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for key in ("Versions", "DeleteMarkers")
            for v in paginate(s3, "list_object_versions", key, Bucket=name)
        ]
        if rows:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": rows}).get("Errors")
            if errors:
                raise AssertionError(f"objects left in the bucket: {errors[:3]!r}")
        s3.delete_bucket(Bucket=name)

    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(drain, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("readme.txt", "replacement input\n")
    s3.put_object(Bucket=name, Key=_SOURCE_KEY, Body=archive.getvalue())
    return name


def _role(ctx, iam, bucket):
    """A role CodePipeline assumes, allowed only the bucket it reads and writes."""
    name = ctx.unique_name("sim2real-cfncp-tk-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codepipeline.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                   "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"],
        "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="store", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="store"), "NoSuchEntity"
    ))
    return arn


def _template(pipeline, role_arn, bucket):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pipeline": {"Type": "AWS::CodePipeline::Pipeline", "Properties": {
            "Name": pipeline,
            "RoleArn": role_arn,
            "PipelineType": "V2",
            "ArtifactStore": {"Type": "S3", "Location": bucket},
            "Stages": [
                {"Name": "Source", "Actions": [{
                    "Name": "Pull",
                    "ActionTypeId": {"Category": "Source", "Owner": "AWS",
                                     "Provider": "S3", "Version": "1"},
                    "Configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                      "PollForSourceChanges": "false"},
                    "OutputArtifacts": [{"Name": "Bundle"}],
                }]},
                {"Name": "Hold", "Actions": [{
                    "Name": "Approve",
                    "ActionTypeId": {"Category": "Approval", "Owner": "AWS",
                                     "Provider": "Manual", "Version": "1"},
                }]},
            ],
            "Tags": [{"Key": "sim2real-pipeline", "Value": pipeline}],
        }}},
        "Outputs": {
            "Ref": {"Value": {"Ref": "Pipeline"}},
            "Version": {"Value": {"Fn::GetAtt": ["Pipeline", "Version"]}},
        },
    })


def _deploy(ctx, cf, template):
    """A CREATE_COMPLETE stack; a fresh stack is tried only while the new role is unassumable."""
    for attempt in range(_STACK_ATTEMPTS):
        stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfncp-tk-"), template)
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        if status == "CREATE_COMPLETE":
            return stack_id
        reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
                   if e["ResourceStatus"] == "CREATE_FAILED"]
        if attempt == _STACK_ATTEMPTS - 1 or not any("AssumeRole" in r for r in reasons):
            raise AssertionError(f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
        delete_stack(cf, stack_id)
        time.sleep(10 * (attempt + 1))
    raise AssertionError("unreachable")


def _stop_executions(cp, name):
    """Abandon every running execution of ``name`` and wait until none is running."""
    def running():
        return [e for e in paginate(cp, "list_pipeline_executions",
                                    "pipelineExecutionSummaries", pipelineName=name)
                if e["status"] in ("InProgress", "Stopping")]

    try:
        active = running()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for e in active:
        if e["status"] != "InProgress":
            continue
        try:
            cp.stop_pipeline_execution(pipelineName=name, abandon=True, reason="teardown",
                                       pipelineExecutionId=e["pipelineExecutionId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PipelineExecutionNotStoppableException":
                raise
    until(running, lambda r: r == [], timeout_s=45.0)


def _listed(cp, name):
    return [p["name"] for p in paginate(cp, "list_pipelines", "pipelines") if p["name"] == name]


def _occupy(cp, name, role_arn, bucket, hold="Hold"):
    """CreatePipeline of ``name`` through CodePipeline itself, its second stage named ``hold``."""
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Pull",
                "actionTypeId": {"category": "Source", "owner": "AWS",
                                 "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Bundle"}],
            }]},
            {"name": hold, "actions": [{
                "name": "Approve",
                "actionTypeId": {"category": "Approval", "owner": "AWS",
                                 "provider": "Manual", "version": "1"},
            }]},
        ],
    }
    return cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])


def _refusal(fn):
    """``(code, message)`` of the error ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _shape(cp, name):
    got = cp.get_pipeline(name=name)["pipeline"]
    return got["name"], got["version"], [s["name"] for s in got["stages"]]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a stack's AWS::CodePipeline::Pipeline to a name another pipeline holds rolls back.

    It fails naming the held pipeline, which CreatePipeline also refuses; a free name works.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codepipeline-pipeline.html
    """
    cf = ctx.client("cloudformation")
    cp = ctx.client("codepipeline")
    bucket = _bucket(ctx, ctx.client("s3"))
    role_arn = _role(ctx, ctx.client("iam"), bucket)
    first = ctx.unique_name("sim2real-cfncp-tk-a-")[:100]
    taken = ctx.unique_name("sim2real-cfncp-tk-h-")[:100]
    free = ctx.unique_name("sim2real-cfncp-tk-c-")[:100]
    ctx.on_cleanup(lambda: _stop_executions(cp, free))
    ctx.on_cleanup(lambda: _stop_executions(cp, first))

    stack_id = _deploy(ctx, cf, _template(first, role_arn, bucket))
    # The stack's create proved the role assumable, so the holder's create needs no retry.
    _occupy(cp, taken, role_arn, bucket)
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=taken), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _stop_executions(cp, taken))
    holder = _shape(cp, taken)
    assert holder == (taken, 1, ["Source", "Hold"]), f"the holder reads {holder!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(taken, role_arn, bucket))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"a rename onto a held name ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    failed = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
              if e["LogicalResourceId"] == "Pipeline" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(failed) == 1, f"one UPDATE_FAILED row for the refused replacement, got {failed!r}"
    got = _refusal(lambda: _occupy(cp, taken, role_arn, bucket, hold="Gate"))
    assert got == ("PipelineNameInUseException", (
        f"A pipeline with the name '{taken}' already exists in account '{ctx.account}'"
    )), (
        f"CreatePipeline of a second pipeline named {taken!r}: {got!r}"
    )
    held = (f"Pipeline '{taken}' already exists", "HandlerErrorCode: AlreadyExists")
    assert [part in failed[0] for part in held] == [True, True], (
        f"the stack's UPDATE_FAILED reason {failed[0]!r} does not name {held!r}"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Pipeline"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert (physical, stack_outputs(cf, stack_id)["Ref"]) == (first, first), (
        f"after the rollback the stack's Pipeline is {physical!r}, expected {first!r}"
    )
    assert _shape(cp, first) == (first, 1, ["Source", "Hold"]), (
        f"the stack's own pipeline reads {_shape(cp, first)!r} after the rollback"
    )
    assert _shape(cp, taken) == holder, f"the holder reads {_shape(cp, taken)!r}, was {holder!r}"
    tags_now = {t["key"]: t["value"] for t in paginate(
        cp, "list_tags_for_resource", "tags",
        resourceArn=cp.get_pipeline(name=taken)["metadata"]["pipelineArn"])}
    assert tags_now == {"sim2real": CHECK}, f"the holder's tags changed to {tags_now!r}"

    _stop_executions(cp, first)
    cf.update_stack(StackName=stack_id, TemplateBody=_template(free, role_arn, bucket))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the rename onto a free name ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["Ref"] == free, "the stack must now hold the free name"
    assert _shape(cp, free) == (free, 1, ["Source", "Hold"]), f"the replacement reads {_shape(cp, free)!r}"
    until(lambda: _listed(cp, first), lambda r: r == [])
    got = _refusal(lambda: cp.get_pipeline(name=first))
    assert got == (
        "PipelineNotFoundException",
        f"Account '{ctx.account}' does not have a pipeline with name '{first}'",
    ), f"GetPipeline of the deleted first pipeline: {got!r}"

    _stop_executions(cp, free)
    delete_stack(cf, stack_id)
    assert _shape(cp, taken) == holder, "deleting the stack must leave the holder in place"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
