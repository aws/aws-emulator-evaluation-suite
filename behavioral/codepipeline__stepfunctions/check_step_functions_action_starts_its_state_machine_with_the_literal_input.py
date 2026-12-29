"""step-functions-action-starts-its-state-machine-with-the-literal-input."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "step-functions-action-starts-its-state-machine-with-the-literal-input"
GROUP = "invoke-action"
SERVICES = ["codepipeline", "stepfunctions"]

_TAG = {"Key": "sim2real", "Value": "cp-sfn-literal"}
_DONE = ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, cap_s: float = 300.0):
    """Read until ``done(value)``, at most ``cap_s`` and never past the check's own budget."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _empty_versioned_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, service: str, policy: dict | None) -> str:
    name = ctx.unique_name("sim2real-cpsfn-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
            "NoSuchEntity"))
    return arn


def _first_use(call, code: str, words: str):
    """A new role is refused until IAM propagates it; retry only that refusal, with backoff."""
    delay = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] != code or words not in err.get("Message", ""):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _running(sfn, arn: str) -> list:
    return [e["name"] for page in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=arn, statusFilter="RUNNING") for e in page["executions"]]


def _delete_state_machine(sfn, arn: str) -> None:
    """Delete once no execution runs; a DELETING machine with none running no longer uses its role."""
    deadline = time.monotonic() + 45
    while _running(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError("state machine executions still running 45 s into teardown")
        time.sleep(2)
    sfn.delete_state_machine(stateMachineArn=arn)
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if state == "DELETING" and not _running(sfn, arn):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine is {state!r} 45 s into teardown")
        time.sleep(2)


def _status(cp, pipeline: str, execution_id: str):
    """The execution's status, or None while a just-started execution is not yet readable."""
    try:
        return cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution_id)[
            "pipelineExecution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineExecutionNotFoundException":
            return None
        raise


def _settle_executions(cp, name: str) -> None:
    """Abandon any execution still running, then wait until every one is terminal."""
    try:
        ids = [s["pipelineExecutionId"] for page in
               cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
               for s in page["pipelineExecutionSummaries"] if s["status"] not in _DONE]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for eid in ids:
        cp.stop_pipeline_execution(pipelineName=name, pipelineExecutionId=eid, abandon=True,
                                   reason="check teardown")
    deadline = time.monotonic() + 45
    for eid in ids:
        while cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=eid)[
                "pipelineExecution"]["status"] not in _DONE:
            if time.monotonic() > deadline:
                raise AssertionError(f"pipeline execution {eid} still running after its stop")
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Step Functions invoke action starts its state machine under ExecutionNamePrefix plus the
    action execution id, passes the Literal Input unchanged, and publishes that execution's ARN.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-StepFunctions.html
    """
    cp = ctx.client("codepipeline")
    sfn = ctx.client("stepfunctions")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cpsfn-").lower()
    kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda: _empty_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("readme.txt", "source for a state machine invocation\n")
    s3.put_object(Bucket=bucket, Key="src.zip", Body=archive.getvalue())

    sm_name = ctx.unique_name("sim2real-cpsfn-")
    sm_role = _role(ctx, iam, "states.amazonaws.com", None)
    definition = {"StartAt": "Echo", "States": {"Echo": {
        "Type": "Pass", "Parameters": {"heard.$": "$.token", "kind": "pass"}, "End": True}}}
    sm_arn = _first_use(lambda: sfn.create_state_machine(
        name=sm_name, definition=json.dumps(definition), roleArn=sm_role, type="STANDARD",
        tags=[{"key": "sim2real", "value": "cp-sfn-literal"}])["stateMachineArn"],
        "AccessDeniedException", "assume")
    ctx.on_cleanup(_teardown(lambda: _delete_state_machine(sfn, sm_arn), "StateMachineDoesNotExist"))
    partition = sm_arn.split(":")[1]
    assert sm_arn == f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}", (
        f"the state machine ARN does not name the machine created ({len(sm_arn)} chars)")

    exec_prefix = f"{partition}:states:{ctx.region}:{ctx.account}:execution:{sm_name}"
    pipe_role = _role(ctx, iam, "codepipeline.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                        "s3:GetBucketVersioning", "s3:ListBucket"],
             "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["states:StartExecution", "states:DescribeStateMachine"],
             "Resource": sm_arn},
            {"Effect": "Allow", "Action": ["states:DescribeExecution"],
             "Resource": f"arn:{exec_prefix}:*"},
        ]})
    # fixed-wait: an inline policy has no readable propagation state; the action uses it at once
    time.sleep(10)

    token = uuid.uuid4().hex
    literal = json.dumps({"token": token, "note": "literal input"})
    name_prefix = "relay"
    pipeline = ctx.unique_name("sim2real-cpsfn-")
    declaration = {
        "name": pipeline, "roleArn": pipe_role, "pipelineType": "V2", "executionMode": "QUEUED",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "src.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}]}]},
            {"name": "Invoke", "actions": [{
                "name": "Run", "runOrder": 1, "namespace": "Machine",
                "actionTypeId": {"category": "Invoke", "owner": "AWS",
                                 "provider": "StepFunctions", "version": "1"},
                "configuration": {"StateMachineArn": sm_arn, "ExecutionNamePrefix": name_prefix,
                                  "InputType": "Literal", "Input": literal},
                "outputArtifacts": [{"name": "MachineOut"}]}]},
        ],
    }
    _first_use(lambda: cp.create_pipeline(pipeline=declaration, tags=[
        {"key": "sim2real", "value": "cp-sfn-literal"}]), "InvalidStructureException", "AssumeRole")
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _settle_executions(cp, pipeline))

    started = _wait(ctx, lambda: [s for page in cp.get_paginator(
        "list_pipeline_executions").paginate(pipelineName=pipeline)
        for s in page["pipelineExecutionSummaries"]], bool, "the execution CreatePipeline starts")
    execution_id = started[-1]["pipelineExecutionId"]
    assert _UUID.fullmatch(execution_id), f"pipeline execution id is not a UUID: {execution_id!r}"
    status = _wait(ctx, lambda: _status(cp, pipeline, execution_id), lambda s: s in _DONE,
                   "the pipeline execution to finish")
    rows = [d for page in cp.get_paginator("list_action_executions").paginate(
        pipelineName=pipeline, filter={"pipelineExecutionId": execution_id})
        for d in page["actionExecutionDetails"]]
    run_rows = [d for d in rows if d["actionName"] == "Run"]
    assert status == "Succeeded", (
        f"the pipeline execution ended {status!r}; Run action rows {run_rows!r}")
    assert len(run_rows) == 1, f"expected one Run action execution, got {run_rows!r}"
    action = run_rows[0]
    action_id = action["actionExecutionId"]
    assert _UUID.fullmatch(action_id), f"action execution id is not a UUID: {action_id!r}"

    expected_arn = f"arn:{exec_prefix}:{name_prefix}-{action_id}"
    variables = action["output"]["outputVariables"]
    assert variables == {"StateMachineArn": sm_arn, "ExecutionArn": expected_arn}, (
        f"the action's output variables are {variables!r}; expected the machine ARN and an "
        f"execution named {name_prefix}-<action execution id>")

    names = _wait(ctx, lambda: [e["name"] for page in sfn.get_paginator(
        "list_executions").paginate(stateMachineArn=sm_arn) for e in page["executions"]],
        bool, "the state machine's execution list to show the run")
    assert names == [f"{name_prefix}-{action_id}"], (
        f"the state machine ran executions {names!r}; expected exactly the action's one")

    described = sfn.describe_execution(executionArn=expected_arn)
    assert described["status"] == "SUCCEEDED", f"the execution ended {described['status']!r}"
    assert described["input"] == literal, (
        f"the state machine received {described['input']!r}, not the Literal Input {literal!r}")
    assert json.loads(described["output"]) == {"heard": token, "kind": "pass"}, (
        f"the execution output is {described['output']!r}")

    location = action["output"]["outputArtifacts"][0]["s3location"]
    assert location["bucket"] == bucket, f"output artifact written to {location!r}"
    body = s3.get_object(Bucket=bucket, Key=location["key"])["Body"].read()
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        members = zf.namelist()
        assert members == ["output.json"], f"the output artifact holds {members!r}"
        carried = json.loads(zf.read("output.json"))
    assert carried == json.loads(described["output"]), (
        f"the output artifact carries {carried!r}, not the execution's output")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
