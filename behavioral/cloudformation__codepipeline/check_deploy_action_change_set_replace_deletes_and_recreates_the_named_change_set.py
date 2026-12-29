"""deploy-action-change-set-replace-deletes-and-recreates-the-named-change-set."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-action-change-set-replace-deletes-and-recreates-the-named-change-set"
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


def _assert_no_stack(cf, name):
    try:
        found = cf.describe_stacks(StackName=name)["Stacks"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == ("ValidationError", f"Stack with id {name} does not exist"), (
            f"describing stack {name} answered {got!r}")
        return
    raise AssertionError(f"stack {name} exists: {[s['StackStatus'] for s in found]!r}")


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


def _template(extra):
    resources = {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    if extra:
        resources["Second"] = {"Type": "AWS::CloudFormation::WaitConditionHandle"}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _named_change_sets(cf, stack_id, change_set):
    return [s for page in cf.get_paginator("list_change_sets").paginate(StackName=stack_id)
            for s in page["Summaries"] if s["ChangeSetName"] == change_set]


def _planned(cf, change_set_id):
    described = cf.describe_change_set(ChangeSetName=change_set_id)
    return described, sorted((c["ResourceChange"]["LogicalResourceId"],
                              c["ResourceChange"]["Action"]) for c in described["Changes"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A deploy action in CHANGE_SET_REPLACE mode creates the named change set without executing it.

    On the next run it deletes that change set and creates a new one from the new template.
    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-CloudFormation.html
    """
    cf = ctx.client("cloudformation")
    cp = ctx.client("codepipeline")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    run_budget = max(60.0, min(300.0, (left - 120.0) / 2))

    stack_name = ctx.unique_name("sim2real-xsvc-cfncs-stk-")[:120]
    change_set = "sim2real-pending"
    cfn_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-cfncs-cfn-")[:64],
                     "cloudformation.amazonaws.com", [
                         {"Effect": "Allow", "Action": "cloudformation:DescribeStacks",
                          "Resource": "*"}])
    partition = cfn_role.split(":")[1]
    stack_arns = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:stack/{stack_name}/*"
    bucket = _bucket(ctx, s3, "sim2real-xsvc-cfncs-")
    s3.put_object(Bucket=bucket, Key="source.zip", Body=_zip({"stack.json": _template(False)}))
    role = _pipeline_role(ctx, iam, ctx.unique_name("sim2real-xsvc-cfncs-cp-")[:64], partition,
                          bucket, stack_arns, cfn_role, [
                              "cloudformation:CreateChangeSet", "cloudformation:DeleteChangeSet",
                              "cloudformation:DescribeChangeSet", "cloudformation:DescribeStacks",
                              "cloudformation:DescribeStackEvents"])
    _assert_no_stack(cf, stack_name)

    pipeline = ctx.unique_name("sim2real-xsvc-cfncs-pl-")[:100]
    ctx.on_cleanup(lambda: _stack_gone_or_delete(cf, stack_name))
    first = _create_pipeline(ctx, cp, _declaration(pipeline, role, bucket, [_deploy_action(
        "Plan", 1, {"ActionMode": "CHANGE_SET_REPLACE", "StackName": stack_name,
                    "ChangeSetName": change_set, "TemplatePath": "Src::stack.json",
                    "RoleArn": cfn_role})]))
    ended = _run_to_end(cp, pipeline, first, run_budget)
    record = _action_record(cp, pipeline, first, "Plan")
    assert ended["status"] == "Succeeded", (
        f"first execution ended {ended['status']!r}; Plan action {record['status']!r}")

    stack_id = cf.describe_stacks(StackName=stack_name)["Stacks"][0]["StackId"]
    assert re.fullmatch(rf"arn:{partition}:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/{re.escape(stack_name)}/[0-9a-f-]{{36}}", stack_id), (
        f"StackId has an unexpected form: {stack_id!r}")
    change_set_arn = (rf"arn:{partition}:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                      rf"changeSet/{re.escape(change_set)}/[0-9a-f-]{{36}}")
    listed = _named_change_sets(cf, stack_id, change_set)
    assert len(listed) == 1, f"expected one change set named {change_set}, got {len(listed)}"
    first_id = listed[0]["ChangeSetId"]
    assert re.fullmatch(change_set_arn, first_id), f"ChangeSetId has an unexpected form: {first_id!r}"
    described, planned = _planned(cf, first_id)
    assert (described["Status"], described["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"first change set is {(described['Status'], described['ExecutionStatus'])!r}")
    assert planned == [("Anchor", "Add")], f"first change set plans {planned!r}"
    resources = cf.list_stack_resources(StackName=stack_id)["StackResourceSummaries"]
    assert resources == [], f"the change set was executed: stack holds {resources!r}"

    s3.put_object(Bucket=bucket, Key="source.zip", Body=_zip({"stack.json": _template(True)}))
    second = cp.start_pipeline_execution(name=pipeline)["pipelineExecutionId"]
    assert re.fullmatch(_EXEC_ID, second), f"execution id has an unexpected form: {second!r}"
    ended = _run_to_end(cp, pipeline, second, run_budget)
    record = _action_record(cp, pipeline, second, "Plan")
    assert ended["status"] == "Succeeded", (
        f"second execution ended {ended['status']!r}; Plan action {record['status']!r}")

    listed = _named_change_sets(cf, stack_id, change_set)
    assert len(listed) == 1, f"expected one change set named {change_set}, got {len(listed)}"
    second_id = listed[0]["ChangeSetId"]
    assert re.fullmatch(change_set_arn, second_id), (
        f"ChangeSetId has an unexpected form: {second_id!r}")
    assert second_id != first_id, "the change set was kept rather than replaced"
    described, planned = _planned(cf, second_id)
    assert (described["Status"], described["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"second change set is {(described['Status'], described['ExecutionStatus'])!r}")
    assert planned == [("Anchor", "Add"), ("Second", "Add")], f"second change set plans {planned!r}"
    try:
        cf.describe_change_set(ChangeSetName=first_id)
        raise AssertionError("the replaced change set still answers DescribeChangeSet")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == ("ChangeSetNotFound", f"ChangeSet [{first_id}] does not exist"), (
            f"describing the replaced change set answered {got!r}")
    resources = cf.list_stack_resources(StackName=stack_id)["StackResourceSummaries"]
    assert resources == [], f"the change set was executed: stack holds {resources!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
