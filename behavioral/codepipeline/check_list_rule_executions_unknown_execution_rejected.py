"""list-rule-executions-unknown-execution-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-executions-unknown-execution-rejected"
GROUP = "rule-executions"
SERVICES = ["codepipeline"]


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success fails the check, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _unless_missing(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, budget_s=240.0):
    """Read until ``done`` holds; reads first, then backs off from 2 s; raises on timeout."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 30.0, 5.0))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.4, 6.0)


def _own_bucket(ctx, s3, versioned):
    bucket = ctx.unique_name("sim2real-cpl-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete():
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                          for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
                if doomed:
                    left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                    if left:
                        raise AssertionError(f"{len(left)} object(s) not deleted: {left[:2]!r}")
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _own_role(ctx, iam, service, statements):
    role = ctx.unique_name("sim2real-cpl-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scoped",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_unless_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scoped"), "NoSuchEntity"))
    return arn


def _bucket_access(*buckets):
    return {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                                          "s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{b}" for b in buckets] + [f"arn:aws:s3:::{b}/*" for b in buckets]}


def _put_source(s3, bucket, key):
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("release.txt", "release candidate\n")
    s3.put_object(Bucket=bucket, Key=key, Body=blob.getvalue())


def _source_stage(bucket, key):
    return {"name": "Source", "actions": [{
        "name": "Fetch", "outputArtifacts": [{"name": "Src"}],
        "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
        "configuration": {"S3Bucket": bucket, "S3ObjectKey": key, "PollForSourceChanges": "false"}}]}


def _approval(name):
    return {"name": name, "runOrder": 1,
            "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"}}


def _create_pipeline(ctx, cp, declaration):
    """CreatePipeline, waiting out only the refusal a just-created role's propagation causes."""
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(2 + 2 * attempt)
    name = declaration["name"]
    ctx.on_cleanup(_unless_missing(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException"))


def _run_status(cp, pipeline, run_id):
    """A run's status; None while the run is not yet readable after its start."""
    try:
        return cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id)[
            "pipelineExecution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineExecutionNotFoundException":
            return None
        raise


_RUN_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ENDED = ("Succeeded", "Failed", "Stopped", "Superseded", "Cancelled")


def _start(ctx, cp, pipeline, variables=None):
    kwargs = {"name": pipeline}
    if variables:
        kwargs["variables"] = [{"name": k, "value": v} for k, v in variables.items()]
    run_id = cp.start_pipeline_execution(**kwargs)["pipelineExecutionId"]
    assert _RUN_ID.fullmatch(run_id), f"StartPipelineExecution should answer a uuid run id, got {run_id!r}"

    def stop_if_running():
        if _run_status(cp, pipeline, run_id) in ("InProgress", None):
            try:
                cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=run_id, abandon=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                         "PipelineExecutionNotFoundException"):
                    raise
        if _run_status(cp, pipeline, run_id) == "Stopping":
            _until(ctx, lambda: _run_status(cp, pipeline, run_id), lambda s: s != "Stopping",
                   "run stopped", budget_s=45.0)

    ctx.on_cleanup(stop_if_running)
    return run_id


def _ended(ctx, cp, pipeline, run_id):
    return _until(ctx, lambda: _run_status(cp, pipeline, run_id), lambda s: s in _ENDED,
                  f"run {run_id} ended")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRuleExecutions filtered to an execution id the pipeline never ran is refused with
    PipelineExecutionNotFoundException naming that id and the pipeline, while the pipeline's own
    run id lists exactly that run's rule evaluation."""
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    store = _own_bucket(ctx, s3, versioned=False)
    source = _own_bucket(ctx, s3, versioned=True)
    _put_source(s3, source, "candidate.zip")
    role = _own_role(ctx, ctx.client("iam"), "codepipeline.amazonaws.com", [_bucket_access(store, source)])

    name = ctx.unique_name("sim2real-cpl-")
    _create_pipeline(ctx, cp, {
        "name": name, "roleArn": role, "pipelineType": "V2", "executionMode": "SUPERSEDED",
        "artifactStore": {"type": "S3", "location": store},
        "variables": [{"name": "release", "defaultValue": "hold"}],
        "stages": [
            _source_stage(source, "candidate.zip"),
            {"name": "Gate", "actions": [_approval("Ship")],
             "beforeEntry": {"conditions": [{"result": "FAIL", "rules": [{
                 "name": "ReleaseIsGo",
                 "ruleTypeId": {"category": "Rule", "owner": "AWS", "provider": "VariableCheck", "version": "1"},
                 "configuration": {"Variable": "#{variables.release}", "Value": "go", "Operator": "EQ"}}]}]}},
        ],
    })

    run_id = _start(ctx, cp, name)
    status = _ended(ctx, cp, name, run_id)
    assert status == "Failed", f"the run whose entry rule fails should end Failed, got {status!r}"

    def listed_for(execution_id):
        return cp.list_rule_executions(pipelineName=name, filter={"pipelineExecutionId": execution_id})[
            "ruleExecutionDetails"]

    own = _until(ctx, lambda: listed_for(run_id),
                 lambda d: bool(d) and all(r["status"] != "InProgress" for r in d), "the run's rule evaluation")
    seen = [(r["pipelineExecutionId"] == run_id, r["stageName"], r["ruleName"]) for r in own]
    assert seen == [(True, "Gate", "ReleaseIsGo")], f"the own run should list its one Gate rule, got {seen!r}"

    never_ran = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{name}/never-ran"))
    assert never_ran != run_id, "the unknown id must differ from the run id"
    got = _refusal(lambda: listed_for(never_ran))
    assert got == (
        "PipelineExecutionNotFoundException",
        f"Pipeline Execution with id '{never_ran}' does not exist in pipeline with name '{name}'",
    ), f"unexpected refusal for an id the pipeline never ran: {got!r}"

    again = [(r["ruleExecutionId"], r["status"]) for r in listed_for(run_id)]
    assert again == [(r["ruleExecutionId"], r["status"]) for r in own], (
        f"the refused read should leave the own run's listing as it was, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
