"""event-trigger-batching-condition-without-batch-size-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-trigger-batching-condition-without-batch-size-rejected"
GROUP = "eventing"
SERVICES = ["events", "glue"]

_TAG = {"sim2real": "event-batch-size-required"}
_SOURCE = "sim2real.batch-size-required"
_DETAIL_TYPE = "sim2real.BatchSizeRequired"
_WINDOW_S = 60
_JOB_RUN_ID = re.compile(r"jr_[0-9a-f]{64}")
_WORKFLOW_RUN_ID = re.compile(r"wr_[0-9a-f]{64}")

# The job records that it ran inside the workflow run that started it.
_MARKER = b"""import sys
import boto3

opts = dict(zip(sys.argv[1::2], sys.argv[2::2]))
if opts.get('--WORKFLOW_RUN_ID'):
    boto3.client('glue', region_name=opts['--REGION']).put_workflow_run_properties(
        Name=opts['--WORKFLOW_NAME'], RunId=opts['--WORKFLOW_RUN_ID'],
        RunProperties={'marker': opts['--MARK']})
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {got!r}")


def _until(ctx, probe, done, what: str, budget_s: float):
    """Poll ``probe`` until ``done`` holds on its result; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(budget_s, left - 90.0))
    delay = 1.0
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listed = s3.list_object_versions(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    keys = [{"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in listed.get("Versions", []) + listed.get("DeleteMarkers", [])]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, name: str, principal: str, statements: list) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of {len(arn)} characters")
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                             "NoSuchEntity"))
    return arn


def _quiesce(glue, workflow: str) -> None:
    """Stop any run still RUNNING and wait until none is, so its job and role can go."""
    deadline = time.monotonic() + 45.0
    while True:
        try:
            runs = glue.get_workflow_runs(Name=workflow)["Runs"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        live = [r for r in runs if r["Status"] in ("RUNNING", "STOPPING")]
        if not live:
            return
        for r in live:
            if r["Status"] == "RUNNING":
                try:
                    glue.stop_workflow_run(Name=workflow, RunId=r["WorkflowRunId"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "IllegalWorkflowStateException":
                        raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow {workflow} still has live runs: {live!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTrigger refuses an EVENT trigger whose EventBatchingCondition has a BatchWindow but no
    BatchSize and creates nothing; the same trigger with BatchSize is accepted and an EventBridge
    event then starts the workflow, which runs its job to COMPLETED.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/starting-workflow-eventbridge.html
    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_EventBatchingCondition.html
    """
    glue = ctx.client("glue")
    # BatchSize is required by the model, so the SDK would refuse the request before sending it.
    unchecked = ctx.client("glue", config=Config(parameter_validation=False))
    events = ctx.client("events")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    stem = ctx.unique_name("sim2real-xsvc-evbs-")
    workflow = f"{stem}-wf"
    workflow_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:workflow/{workflow}"
    mark = stem[-10:]

    events_role = _role(ctx, iam, f"{stem}-ev", "events.amazonaws.com", [
        {"Effect": "Allow", "Action": "glue:notifyEvent", "Resource": workflow_arn}])

    bucket = f"{stem}-code".lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": _TAG["sim2real"]}]})
    s3.put_object(Bucket=bucket, Key="marker.py", Body=_MARKER)

    job_role = _role(ctx, iam, f"{stem}-job", "glue.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"],
         "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
        {"Effect": "Allow", "Action": "glue:PutWorkflowRunProperties", "Resource": workflow_arn}])

    job = f"{stem}-job"
    glue.create_job(Name=job, Role=job_role, MaxCapacity=0.0625, Timeout=10,
                    ExecutionProperty={"MaxConcurrentRuns": 3},
                    Command={"Name": "pythonshell", "PythonVersion": "3.9",
                             "ScriptLocation": f"s3://{bucket}/marker.py"},
                    DefaultArguments={"--REGION": ctx.region, "--MARK": mark}, Tags=_TAG)
    ctx.on_cleanup(lambda: glue.delete_job(JobName=job))

    # A standalone run proves the job role is usable before the workflow depends on it.
    outcomes = []
    for _ in range(6):
        rid = glue.start_job_run(JobName=job)["JobRunId"]
        assert _JOB_RUN_ID.fullmatch(rid), f"StartJobRun returned a run id of {len(rid)} characters"
        solo = _until(ctx, lambda r=rid: glue.get_job_run(JobName=job, RunId=r)["JobRun"],
                      lambda r: r["JobRunState"] in ("SUCCEEDED", "FAILED", "STOPPED",
                                                      "TIMEOUT", "ERROR"),
                      "the standalone job run finishing", 600.0)
        outcomes.append((solo["JobRunState"], solo.get("ErrorMessage")))
        if solo["JobRunState"] == "SUCCEEDED":
            break
    assert outcomes[-1][0] == "SUCCEEDED", f"standalone runs of the job ended {outcomes!r}"

    glue.create_workflow(Name=workflow, Tags=_TAG)
    ctx.on_cleanup(lambda: glue.delete_workflow(Name=workflow))
    ctx.on_cleanup(lambda: _quiesce(glue, workflow))

    trigger = f"{stem}-start"
    # Registered before the refused call, so an unexpected acceptance is still deleted.
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=trigger),
                             "EntityNotFoundException"))
    got = _refusal(lambda: unchecked.create_trigger(
        Name=trigger, WorkflowName=workflow, Type="EVENT", Actions=[{"JobName": job}],
        EventBatchingCondition={"BatchWindow": _WINDOW_S}, Tags=_TAG))
    assert got == ("ValidationException",
                   "1 validation error detected: Value '0' at 'eventBatchingCondition.batchSize' "
                   "failed to satisfy constraint: Member must have value greater than or equal "
                   "to 1"), f"a batching condition without BatchSize was refused with {got!r}"
    absent = _refusal(lambda: glue.get_trigger(Name=trigger))
    assert absent[0] == "EntityNotFoundException", (
        f"the refused trigger must not exist; GetTrigger answered {absent!r}")
    graph = glue.get_workflow(Name=workflow, IncludeGraph=True)["Workflow"].get("Graph", {})
    assert not graph.get("Nodes"), f"the workflow graph holds nodes after the refusal: {graph!r}"

    glue.create_trigger(Name=trigger, WorkflowName=workflow, Type="EVENT",
                        Actions=[{"JobName": job}], Tags=_TAG,
                        EventBatchingCondition={"BatchSize": 1, "BatchWindow": _WINDOW_S})
    batching = glue.get_trigger(Name=trigger)["Trigger"].get("EventBatchingCondition")
    assert batching == {"BatchSize": 1, "BatchWindow": _WINDOW_S}, (
        f"the accepted trigger reads back a batching condition of {batching!r}")

    rule = f"{stem}-rule"
    events.put_rule(Name=rule, State="ENABLED", Tags=[{"Key": "sim2real",
                                                        "Value": _TAG["sim2real"]}],
                    EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE],
                                             "detail": {"stem": [stem]}}))
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    put = events.put_targets(Rule=rule, Targets=[{"Id": "wf", "Arn": workflow_arn,
                                                  "RoleArn": events_role}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["wf"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the workflow: {put!r}"

    def _runs():
        try:
            return glue.get_workflow_runs(Name=workflow)["Runs"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return []
            raise

    runs: list = []
    for _ in range(3):  # a delivery lost to role propagation is followed by one more event
        out = events.put_events(Entries=[{"Source": _SOURCE, "DetailType": _DETAIL_TYPE,
                                          "Detail": json.dumps({"stem": stem})}])
        assert out["FailedEntryCount"] == 0, f"PutEvents refused the event: {out!r}"
        wait_until = time.monotonic() + min(150.0, max(5.0, (ctx.time_left() or 1500.0) - 150.0))
        runs = _runs()
        while not runs and time.monotonic() < wait_until:
            time.sleep(2.0)
            runs = _runs()
        if runs:
            break
    assert runs, "no workflow run started from the matching events"
    assert _WORKFLOW_RUN_ID.fullmatch(runs[-1]["WorkflowRunId"]), (
        f"GetWorkflowRuns listed a run id of {len(runs[-1]['WorkflowRunId'])} characters")

    done = _until(
        ctx, lambda: glue.get_workflow_run(Name=workflow, RunId=runs[-1]["WorkflowRunId"])["Run"],
        lambda r: r["Status"] in ("COMPLETED", "STOPPED", "ERROR"),
        "the event-started workflow run finishing", 900.0)
    assert done["Status"] == "COMPLETED", (
        f"the workflow run ended {done['Status']!r}: {done.get('ErrorMessage')!r}")
    assert done["Statistics"]["SucceededActions"] == 1, (
        f"the run's statistics were {done['Statistics']!r}, expected its one job to succeed")
    props = glue.get_workflow_run_properties(
        Name=workflow, RunId=done["WorkflowRunId"])["RunProperties"]
    assert props.get("marker") == mark, (
        f"the job inside the run wrote marker {props.get('marker')!r}, expected {mark!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
