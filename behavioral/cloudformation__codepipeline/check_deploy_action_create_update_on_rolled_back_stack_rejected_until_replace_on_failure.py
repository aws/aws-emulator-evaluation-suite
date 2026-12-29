"""deploy-action-create-update-on-rolled-back-stack-rejected-until-replace-on-failure."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-action-create-update-on-rolled-back-stack-rejected-until-replace-on-failure"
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


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _empty_bucket_and_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, prefix):
    """A private versioned bucket that holds the source object and the pipeline's artifacts."""
    bucket = ctx.unique_name(prefix).lower()[:63]
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    return bucket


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


def _pipeline_role(ctx, iam, name, partition, bucket, stack_arns, cfn_role, cfn_actions):
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    return _role(ctx, iam, name, "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                    "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"],
         "Resource": [bucket_arn, f"{bucket_arn}/*"]},
        {"Effect": "Allow", "Action": cfn_actions, "Resource": stack_arns},
        {"Effect": "Allow", "Action": "cloudformation:ValidateTemplate", "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": cfn_role}])


def _declaration(name, role, bucket, deploy_actions):
    """A V2 pipeline: an S3 source stage on the check's bucket, then the given deploy actions."""
    return {
        "name": name, "roleArn": role, "pipelineType": "V2", "executionMode": "QUEUED",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "source.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}]}]},
            {"name": "Deploy", "actions": deploy_actions},
        ],
    }


def _deploy_action(name, run_order, configuration):
    return {
        "name": name, "runOrder": run_order,
        "actionTypeId": {"category": "Deploy", "owner": "AWS", "provider": "CloudFormation",
                         "version": "1"},
        "configuration": configuration, "inputArtifacts": [{"name": "Src"}]}


def _create_pipeline(ctx, cp, declaration):
    """CreatePipeline with its delete registered; returns the execution creating it started."""
    name = declaration["name"]
    attempts = 0
    while True:
        attempts += 1
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": name}])
            break
        except ClientError as exc:
            # A just-created pipeline role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempts >= 8:
                raise
            time.sleep(min(2 ** attempts, 15))
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException"))
    first = _wait_for(
        lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
        lambda xs: len(xs) >= 1, 90.0, "the first pipeline execution")[-1]["pipelineExecutionId"]
    assert re.fullmatch(_EXEC_ID, first), f"execution id has an unexpected form: {first!r}"
    return first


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
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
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


def _action_record(cp, pipeline, execution_id, action):
    rows = [d for d in cp.list_action_executions(
        pipelineName=pipeline, filter={"pipelineExecutionId": execution_id}
    )["actionExecutionDetails"] if d["actionName"] == action]
    assert len(rows) == 1, f"expected one {action} action execution, got {len(rows)}"
    return rows[0]


def _outputs(stack):
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


_FAILING = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
        # Nothing signals the handle, so the condition times out and the create rolls back.
        "Gate": {"Type": "AWS::CloudFormation::WaitCondition",
                 "Properties": {"Handle": {"Ref": "Handle"}, "Timeout": "1"}},
    },
})


def _good(marker):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
        "Outputs": {"Marker": {"Value": marker}},
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CREATE_UPDATE deploy action fails on a ROLLBACK_COMPLETE stack and leaves it in place.

    The same action in REPLACE_ON_FAILURE mode deletes that stack and creates a new one.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/continuous-delivery-codepipeline-action-reference.html
    """
    cf = ctx.client("cloudformation")
    cp = ctx.client("codepipeline")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    run_budget = max(60.0, min(300.0, (left - 240.0) / 2))

    stack_name = ctx.unique_name("sim2real-xsvc-cfnrf-stk-")[:120]
    marker = f"replaced-{stack_name[-8:]}"
    cfn_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-cfnrf-cfn-")[:64],
                     "cloudformation.amazonaws.com", [
                         {"Effect": "Allow", "Action": "cloudformation:DescribeStacks",
                          "Resource": "*"}])
    partition = cfn_role.split(":")[1]
    stack_arns = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:stack/{stack_name}/*"
    bucket = _bucket(ctx, s3, "sim2real-xsvc-cfnrf-")
    s3.put_object(Bucket=bucket, Key="source.zip", Body=_zip({"stack.json": _good(marker)}))

    # The rolled-back stack, created with the check's own credentials.
    ctx.on_cleanup(lambda: _stack_gone_or_delete(cf, stack_name))
    failed_id = cf.create_stack(
        StackName=stack_name, TemplateBody=_FAILING,
        Tags=[{"Key": "sim2real", "Value": stack_name}])["StackId"]
    assert re.fullmatch(rf"arn:{partition}:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/{re.escape(stack_name)}/[0-9a-f-]{{36}}", failed_id), (
        f"StackId has an unexpected form: {failed_id!r}")
    status = _wait_for(lambda: cf.describe_stacks(StackName=failed_id)["Stacks"][0]["StackStatus"],
                       lambda s: not s.endswith("_IN_PROGRESS"), 300.0, "a rolled-back stack")
    assert status == "ROLLBACK_COMPLETE", f"the timed-out stack ended {status!r}"

    role = _pipeline_role(ctx, iam, ctx.unique_name("sim2real-xsvc-cfnrf-cp-")[:64], partition,
                          bucket, stack_arns, cfn_role, [
                              "cloudformation:CreateStack", "cloudformation:UpdateStack",
                              "cloudformation:DeleteStack", "cloudformation:DescribeStacks",
                              "cloudformation:DescribeStackEvents", "cloudformation:GetTemplate"])
    pipeline = ctx.unique_name("sim2real-xsvc-cfnrf-pl-")[:100]
    declaration = _declaration(pipeline, role, bucket, [_deploy_action(
        "Stack", 1, {"ActionMode": "CREATE_UPDATE", "StackName": stack_name,
                     "TemplatePath": "Src::stack.json", "RoleArn": cfn_role})])
    first = _create_pipeline(ctx, cp, declaration)
    ended = _run_to_end(cp, pipeline, first, run_budget)
    record = _action_record(cp, pipeline, first, "Stack")
    assert (record["status"], ended["status"]) == ("Failed", "Failed"), (
        f"CREATE_UPDATE on the rolled-back stack: action {record['status']!r}, "
        f"execution {ended['status']!r}")
    code = record.get("output", {}).get("executionResult", {}).get("errorDetails", {}).get("code")
    assert code == "JobFailed", f"the failed action reports error code {code!r}"
    kept = cf.describe_stacks(StackName=stack_name)["Stacks"][0]
    assert (kept["StackId"], kept["StackStatus"]) == (failed_id, "ROLLBACK_COMPLETE"), (
        f"after the refused update the name holds a stack in {kept['StackStatus']!r}, "
        f"same stack: {kept['StackId'] == failed_id}")

    # Only the action mode changes; the next run deploys the identical template.
    declaration = cp.get_pipeline(name=pipeline)["pipeline"]
    declaration["stages"][1]["actions"][0]["configuration"]["ActionMode"] = "REPLACE_ON_FAILURE"
    cp.update_pipeline(pipeline=declaration)
    second = cp.start_pipeline_execution(name=pipeline)["pipelineExecutionId"]
    assert re.fullmatch(_EXEC_ID, second), f"execution id has an unexpected form: {second!r}"
    ended = _run_to_end(cp, pipeline, second, run_budget)
    record = _action_record(cp, pipeline, second, "Stack")
    assert (record["status"], ended["status"]) == ("Succeeded", "Succeeded"), (
        f"REPLACE_ON_FAILURE: action {record['status']!r}, execution {ended['status']!r}")

    replaced = cf.describe_stacks(StackName=stack_name)["Stacks"][0]
    assert replaced["StackId"] != failed_id, "REPLACE_ON_FAILURE kept the rolled-back stack"
    assert replaced["StackStatus"] == "CREATE_COMPLETE", (
        f"the replacement stack is {replaced['StackStatus']!r}")
    assert _outputs(replaced) == {"Marker": marker}, f"replacement outputs {_outputs(replaced)!r}"
    gone = cf.describe_stacks(StackName=failed_id)["Stacks"][0]["StackStatus"]
    assert gone == "DELETE_COMPLETE", f"the rolled-back stack reads {gone!r} after replacement"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
