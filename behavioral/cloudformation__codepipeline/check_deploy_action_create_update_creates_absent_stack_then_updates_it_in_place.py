"""deploy-action-create-update-creates-absent-stack-then-updates-it-in-place."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from urllib.parse import unquote, urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-action-create-update-creates-absent-stack-then-updates-it-in-place"
GROUP = "deploy"
SERVICES = ["cloudformation", "codepipeline"]

_RUNNING = frozenset({"InProgress", "Stopping"})
_EXEC_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s, what):
    """Read every 2 s until ``done(value)``; raise naming ``what`` once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _template(marker, extra):
    """A resource-light stack: a wait condition handle (and optionally a second) plus one output."""
    resources = {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    if extra:
        resources["Second"] = {"Type": "AWS::CloudFormation::WaitConditionHandle"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {"Marker": {"Value": marker}},
    })


def _zip(template):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("stack.json", template)
    return buf.getvalue()


def _empty_bucket_and_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, name, principal, statements):
    """A role ``principal`` may assume, carrying only the inline policy ``statements``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _stack_gone_or_delete(cf, name, budget_s=300.0):
    """Delete the stack named ``name`` if it exists and wait for DELETE_COMPLETE."""
    try:
        stack = cf.describe_stacks(StackName=name)["Stacks"][0]
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) == (
                "ValidationError", f"Stack with id {name} does not exist"):
            return
        raise
    stack_id = stack["StackId"]
    if stack["StackStatus"].endswith("_IN_PROGRESS") and stack["StackStatus"] not in (
            "DELETE_IN_PROGRESS", "REVIEW_IN_PROGRESS"):
        _wait_for(lambda: cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                  lambda s: not s.endswith("_IN_PROGRESS"), budget_s, "a settled stack")
    cf.delete_stack(StackName=stack_id)
    status = _wait_for(
        lambda: cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
        lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"), budget_s, "a deleted stack")
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {name} delete ended {status!r}")


def _run_to_end(cp, pipeline, execution_id, budget_s):
    """The pipeline execution once it leaves InProgress/Stopping."""

    def read():
        try:
            return cp.get_pipeline_execution(pipelineName=pipeline,
                                             pipelineExecutionId=execution_id)["pipelineExecution"]
        except ClientError as exc:
            # A just-started execution id can take a moment to become readable.
            if exc.response["Error"]["Code"] == "PipelineExecutionNotFoundException":
                return None
            raise

    return _wait_for(read, lambda e: e is not None and e["status"] not in _RUNNING, budget_s,
                     f"the end of execution {execution_id}")


def _deploy_record(cp, pipeline, execution_id):
    rows = [d for d in cp.list_action_executions(
        pipelineName=pipeline, filter={"pipelineExecutionId": execution_id}
    )["actionExecutionDetails"] if d["actionName"] == "Stack"]
    assert len(rows) == 1, f"expected one Stack action execution, got {len(rows)}"
    return rows[0]


def _outputs(stack):
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A CloudFormation deploy action in CREATE_UPDATE mode creates the named stack when absent.

    On the next run it updates that same stack in place: one StackId, the kept resource keeps its
    physical id, and the new resource and output value appear.
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-CloudFormation.html
    """
    cf = ctx.client("cloudformation")
    cp = ctx.client("codepipeline")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    run_budget = max(60.0, min(300.0, (left - 120.0) / 2))

    stack_name = ctx.unique_name("sim2real-xsvc-cfncu-stk-")[:120]
    first_marker = f"first-{stack_name[-8:]}"
    second_marker = f"second-{stack_name[-8:]}"

    cfn_role_name = ctx.unique_name("sim2real-xsvc-cfncu-cfn-")[:64]
    cfn_role = _role(ctx, iam, cfn_role_name, "cloudformation.amazonaws.com", [
        {"Effect": "Allow", "Action": "cloudformation:DescribeStacks", "Resource": "*"}])
    partition = cfn_role.split(":")[1]
    stack_arns = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:stack/{stack_name}/*"

    bucket = ctx.unique_name("sim2real-xsvc-cfncu-").lower()[:63]
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key="source.zip", Body=_zip(_template(first_marker, False)))

    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    pipeline_role_name = ctx.unique_name("sim2real-xsvc-cfncu-cp-")[:64]
    pipeline_role = _role(ctx, iam, pipeline_role_name, "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                    "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"],
         "Resource": [bucket_arn, f"{bucket_arn}/*"]},
        {"Effect": "Allow",
         "Action": ["cloudformation:CreateStack", "cloudformation:UpdateStack",
                    "cloudformation:DeleteStack", "cloudformation:DescribeStacks",
                    "cloudformation:DescribeStackEvents", "cloudformation:GetTemplate"],
         "Resource": stack_arns},
        {"Effect": "Allow", "Action": "cloudformation:ValidateTemplate", "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": cfn_role}])

    # The stack name is free before the first run.
    try:
        cf.describe_stacks(StackName=stack_name)
        raise AssertionError(f"stack {stack_name} exists before the pipeline ran")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == ("ValidationError", f"Stack with id {stack_name} does not exist"), (
            f"describing the not-yet-created stack answered {got!r}")

    pipeline = ctx.unique_name("sim2real-xsvc-cfncu-pl-")[:100]
    declaration = {
        "name": pipeline, "roleArn": pipeline_role, "pipelineType": "V2",
        "executionMode": "QUEUED",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "source.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}]}]},
            {"name": "Deploy", "actions": [{
                "name": "Stack", "runOrder": 1,
                "actionTypeId": {"category": "Deploy", "owner": "AWS",
                                 "provider": "CloudFormation", "version": "1"},
                "configuration": {"ActionMode": "CREATE_UPDATE", "StackName": stack_name,
                                  "TemplatePath": "Src::stack.json", "RoleArn": cfn_role},
                "inputArtifacts": [{"name": "Src"}]}]},
        ],
    }
    # Stacks the action creates are deleted after the pipeline, while the role they use still exists.
    ctx.on_cleanup(lambda: _stack_gone_or_delete(cf, stack_name))
    attempts = 0
    while True:
        attempts += 1
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": pipeline}])
            break
        except ClientError as exc:
            # A just-created pipeline role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempts >= 8:
                raise
            time.sleep(min(2 ** attempts, 15))
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))

    # Creating the pipeline starts its first execution on the object already in the bucket.
    first = _wait_for(
        lambda: cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"],
        lambda xs: len(xs) >= 1, 90.0, "the first pipeline execution")[-1]["pipelineExecutionId"]
    assert re.fullmatch(_EXEC_ID, first), f"execution id has an unexpected form: {first!r}"
    ended = _run_to_end(cp, pipeline, first, run_budget)
    record = _deploy_record(cp, pipeline, first)
    assert ended["status"] == "Succeeded", (
        f"first execution ended {ended['status']!r}; Stack action {record['status']!r}")

    created = cf.describe_stacks(StackName=stack_name)["Stacks"][0]
    stack_id = created["StackId"]
    assert re.fullmatch(rf"arn:{partition}:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/{re.escape(stack_name)}/[0-9a-f-]{{36}}", stack_id), (
        f"StackId has an unexpected form: {stack_id!r}")
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"first run left the stack {created['StackStatus']!r}")
    assert created.get("RoleARN") == cfn_role, (
        f"stack RoleARN {created.get('RoleARN')!r} is not the action's RoleArn")
    assert _outputs(created) == {"Marker": first_marker}, f"outputs {_outputs(created)!r}"
    before = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in cf.list_stack_resources(
        StackName=stack_id)["StackResourceSummaries"]}
    assert sorted(before) == ["Anchor"], f"first run created resources {sorted(before)!r}"
    # A wait condition handle's physical id is a presigned HTTPS URL whose path names the stack,
    # a handle id and the logical id.
    handle = urlsplit(before["Anchor"])
    path = unquote(handle.path)
    assert handle.scheme == "https" and handle.query and re.fullmatch(
        rf"/{re.escape(stack_id)}/[0-9a-f-]{{36}}/Anchor", path), (
        f"wait condition handle URL has an unexpected form: scheme {handle.scheme!r}, "
        f"path ends {path.rsplit('/', 1)[-1]!r}, query present {bool(handle.query)}")

    s3.put_object(Bucket=bucket, Key="source.zip", Body=_zip(_template(second_marker, True)))
    second = cp.start_pipeline_execution(name=pipeline)["pipelineExecutionId"]
    assert re.fullmatch(_EXEC_ID, second), f"execution id has an unexpected form: {second!r}"
    ended = _run_to_end(cp, pipeline, second, run_budget)
    record = _deploy_record(cp, pipeline, second)
    assert ended["status"] == "Succeeded", (
        f"second execution ended {ended['status']!r}; Stack action {record['status']!r}")

    updated = cf.describe_stacks(StackName=stack_name)["Stacks"][0]
    assert updated["StackId"] == stack_id, "the second run replaced the stack instead of updating it"
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"second run left the stack {updated['StackStatus']!r}")
    assert _outputs(updated) == {"Marker": second_marker}, f"outputs {_outputs(updated)!r}"
    after = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in cf.list_stack_resources(
        StackName=stack_id)["StackResourceSummaries"]}
    assert sorted(after) == ["Anchor", "Second"], f"second run left resources {sorted(after)!r}"
    assert after["Anchor"] == before["Anchor"], "the kept resource was replaced by the update"

    # Deleting the stack in the check removes it; its StackId then reads DELETE_COMPLETE.
    _stack_gone_or_delete(cf, stack_name)
    final = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"deleted stack reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
