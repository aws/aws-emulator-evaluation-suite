"""list-rule-executions-reports-failed-variable-check-rule."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-executions-reports-failed-variable-check-rule"
GROUP = "rule-executions"
SERVICES = ["codepipeline"]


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


def _stage(cp, pipeline, stage):
    for st in cp.get_pipeline_state(name=pipeline)["stageStates"]:
        if st["stageName"] == stage:
            return st
    raise AssertionError(f"stage {stage!r} missing from the pipeline state")


def _approval_token(cp, pipeline, stage, action, run_id):
    """The pending approval's token once ``run_id`` holds ``stage``, else None."""
    st = _stage(cp, pipeline, stage)
    if st.get("latestExecution", {}).get("pipelineExecutionId") != run_id:
        return None
    for a in st.get("actionStates", []):
        latest = a.get("latestExecution", {})
        if a["actionName"] == action and latest.get("status") == "InProgress" and latest.get("token"):
            return latest["token"]
    return None


def _decide(ctx, cp, pipeline, stage, action, run_id, verdict):
    token = _until(ctx, lambda: _approval_token(cp, pipeline, stage, action, run_id), bool,
                   f"{action} awaiting a decision in run {run_id}")
    cp.put_approval_result(pipelineName=pipeline, stageName=stage, actionName=action, token=token,
                           result={"summary": f"{verdict} by the check", "status": verdict})


def _action_runs(cp, pipeline, run_id, action):
    found = []
    for page in cp.get_paginator("list_action_executions").paginate(
            pipelineName=pipeline, filter={"pipelineExecutionId": run_id}):
        found += [d for d in page["actionExecutionDetails"] if d["actionName"] == action]
    return found


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A VariableCheck entry rule whose variable resolves to another value is listed Failed with the
    resolved value and JobFailed, and the stage's action never runs; a run whose override matches
    lists the rule Succeeded and goes on through the stage."""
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

    def rule_of(run_id):
        details = _until(
            ctx,
            lambda: cp.list_rule_executions(pipelineName=name, filter={"pipelineExecutionId": run_id})[
                "ruleExecutionDetails"],
            lambda d: bool(d) and all(r["status"] != "InProgress" for r in d), f"rule evaluation of {run_id}")
        assert len(details) == 1, f"one rule evaluation expected per run, got {len(details)}"
        return details[0]

    held = _start(ctx, cp, name)
    status = _ended(ctx, cp, name, held)
    assert status == "Failed", f"a run whose entry rule fails should end Failed, got {status!r}"
    rule = rule_of(held)
    assert (rule["stageName"], rule["ruleName"], rule["status"]) == ("Gate", "ReleaseIsGo", "Failed"), rule
    assert rule["input"]["resolvedConfiguration"] == {"Operator": "EQ", "Value": "go", "Variable": "hold"}, (
        f"the rule should record the default it compared, got {rule['input'].get('resolvedConfiguration')!r}"
    )
    code = rule.get("output", {}).get("executionResult", {}).get("errorDetails", {}).get("code")
    assert code == "JobFailed", f"the failed rule should carry errorDetails.code JobFailed, got {code!r}"
    ship_runs = _action_runs(cp, name, held, "Ship")
    assert ship_runs == [], f"the gated approval must not run when entry fails, got {len(ship_runs)} run(s)"

    passed = _start(ctx, cp, name, {"release": "go"})
    assert passed != held, "each StartPipelineExecution should answer a new run id"
    _decide(ctx, cp, name, "Gate", "Ship", passed, "Approved")
    status = _ended(ctx, cp, name, passed)
    assert status == "Succeeded", f"the run whose override matches should succeed, got {status!r}"
    rule = rule_of(passed)
    assert (rule["status"], rule["input"]["resolvedConfiguration"]["Variable"]) == ("Succeeded", "go"), rule
    ship = [d["status"] for d in _action_runs(cp, name, passed, "Ship")]
    assert ship == ["Succeeded"], f"the approval should have run once and succeeded, got {ship!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
