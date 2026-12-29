"""step-functions-action-without-state-machine-arn-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "step-functions-action-without-state-machine-arn-rejected"
GROUP = "invoke-action"
SERVICES = ["codepipeline", "stepfunctions"]

_TAG = {"Key": "sim2real", "Value": "cp-sfn-noarn"}
_DONE = ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` draws; an acceptance raises, naming the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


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


def _declaration(name: str, role: str, bucket: str, configuration: dict) -> dict:
    return {
        "name": name, "roleArn": role, "pipelineType": "V2", "executionMode": "QUEUED",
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
                "name": "Run", "runOrder": 1,
                "actionTypeId": {"category": "Invoke", "owner": "AWS",
                                 "provider": "StepFunctions", "version": "1"},
                "configuration": configuration}]},
        ],
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreatePipeline refuses a Step Functions invoke action whose configuration lacks the required
    StateMachineArn and creates nothing; with the ARN added the same declaration runs the machine.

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
        zf.writestr("notes.txt", "a source the invoke action does not read\n")
    s3.put_object(Bucket=bucket, Key="src.zip", Body=archive.getvalue())

    sm_name = ctx.unique_name("sim2real-cpsfn-")
    sm_role = _role(ctx, iam, "states.amazonaws.com", None)
    definition = {"StartAt": "Done", "States": {"Done": {"Type": "Succeed"}}}
    sm_arn = _first_use(lambda: sfn.create_state_machine(
        name=sm_name, definition=json.dumps(definition), roleArn=sm_role, type="STANDARD",
        tags=[{"key": "sim2real", "value": "cp-sfn-noarn"}])["stateMachineArn"],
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

    pipeline = ctx.unique_name("sim2real-cpsfn-")
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _settle_executions(cp, pipeline))
    broken = _declaration(pipeline, pipe_role, bucket, {"InputType": "Literal", "Input": "{}"})
    delay = 2.0
    for _ in range(8):
        refused = _refusal(lambda: cp.create_pipeline(pipeline=broken))
        if refused[0] != "InvalidStructureException" or "AssumeRole" not in refused[1]:
            break
        time.sleep(delay)  # the new role is not assumable yet: retry only that refusal
        delay = min(delay * 2, 15.0)
    assert refused == ("InvalidActionDeclarationException", "Action configuration for action "
                       "'Run' is missing required configuration 'StateMachineArn'"), (
        f"a Step Functions action without StateMachineArn drew {refused!r}")
    absent = _refusal(lambda: cp.get_pipeline(name=pipeline))
    assert absent == ("PipelineNotFoundException",
                      f"Account '{ctx.account}' does not have a pipeline with name '{pipeline}'"), (
        f"after the refused create the pipeline read answered {absent!r}")

    fixed = _declaration(pipeline, pipe_role, bucket,
                         {"InputType": "Literal", "Input": "{}", "StateMachineArn": sm_arn})
    _first_use(lambda: cp.create_pipeline(pipeline=fixed, tags=[
        {"key": "sim2real", "value": "cp-sfn-noarn"}]), "InvalidStructureException", "AssumeRole")
    started = _wait(ctx, lambda: [s for page in cp.get_paginator(
        "list_pipeline_executions").paginate(pipelineName=pipeline)
        for s in page["pipelineExecutionSummaries"]], bool, "the execution CreatePipeline starts")
    execution_id = started[-1]["pipelineExecutionId"]
    assert _UUID.fullmatch(execution_id), f"pipeline execution id is not a UUID: {execution_id!r}"
    status = _wait(ctx, lambda: _status(cp, pipeline, execution_id), lambda s: s in _DONE,
                   "the pipeline execution to finish")
    assert status == "Succeeded", f"the corrected pipeline's execution ended {status!r}"
    ran = _wait(ctx, lambda: [(e["name"], e["status"]) for page in sfn.get_paginator(
        "list_executions").paginate(stateMachineArn=sm_arn) for e in page["executions"]],
        bool, "the state machine's execution list to show the run")
    assert len(ran) == 1 and ran[0][1] == "SUCCEEDED", (
        f"the corrected action should run the machine once to success, got {ran!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
