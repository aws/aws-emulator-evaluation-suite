"""event-started-workflow-relays-its-event-id-through-a-conditional-chain."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-started-workflow-relays-its-event-id-through-a-conditional-chain"
GROUP = "eventing"
SERVICES = ["events", "glue"]

_TAG = {"sim2real": "event-started-workflow"}
_SOURCE = "sim2real.workflow-relay"
_DETAIL_TYPE = "sim2real.WorkflowRelayRequested"
_DOCUMENTED_DEFAULT_WINDOW_S = 900
_EVENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_JOB_RUN_ID = re.compile(r"jr_[0-9a-f]{64}")
_WORKFLOW_RUN_ID = re.compile(r"wr_[0-9a-f]{64}")

# The first job copies the run's aws:eventIds property into "relay"; the second job hashes
# "relay" with its own salt into "digest". Both read their run from the arguments Glue passes.
_SCRIPT_HEAD = b"""import sys
import boto3

opts = dict(zip(sys.argv[1::2], sys.argv[2::2]))
name = opts.get('--WORKFLOW_NAME')
run_id = opts.get('--WORKFLOW_RUN_ID')
if name and run_id:
    glue = boto3.client('glue', region_name=opts['--REGION'])
    props = glue.get_workflow_run_properties(Name=name, RunId=run_id)['RunProperties']
"""
_FIRST = _SCRIPT_HEAD + b"""    glue.put_workflow_run_properties(
        Name=name, RunId=run_id, RunProperties={'relay': props['aws:eventIds']})
"""
_SECOND = _SCRIPT_HEAD + b"""    import hashlib
    seen = (props['relay'] + '|' + opts['--SALT']).encode()
    glue.put_workflow_run_properties(
        Name=name, RunId=run_id, RunProperties={'digest': hashlib.sha256(seen).hexdigest()})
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


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    try:
        listed = s3.list_object_versions(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
              for v in listed.get("Versions", []) + listed.get("DeleteMarkers", [])]
    if doomed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _make_role(ctx, iam, name: str, principal: str, statements: list) -> str:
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


def _settle_runs(glue, workflow: str) -> None:
    """Stop any run still RUNNING and wait until none is, so its jobs and role can go."""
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


def _job_run_final(glue, job: str, run_id: str, ctx) -> dict:
    return _until(
        ctx, lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"],
        lambda r: r["JobRunState"] in ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"),
        f"job {job} run reaching a final state", 600.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "concern:e2e",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An EventBridge event starts a workflow whose EVENT trigger omitted BatchWindow (read back as
    900 s); the run carries the event's id in aws:eventIds, and a CONDITIONAL trigger hands what
    the first job derived from it to the second, so the run ends COMPLETED with both results.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/starting-workflow-eventbridge.html
    Reference: https://docs.aws.amazon.com/glue/latest/dg/viewing-start-event-info.html
    """
    glue = ctx.client("glue")
    events = ctx.client("events")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()
    partition = caller["Arn"].split(":")[1]
    stem = ctx.unique_name("sim2real-xsvc-evwf-")
    workflow = f"{stem}-wf"
    workflow_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:workflow/{workflow}"
    salt = stem[-8:]

    # The EventBridge role is made first so it has propagated by the time an event is sent.
    events_role = _make_role(ctx, iam, f"{stem}-ev", "events.amazonaws.com", [
        {"Effect": "Allow", "Action": "glue:notifyEvent", "Resource": workflow_arn}])

    bucket = f"{stem}-code".lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": _TAG["sim2real"]}]})
    s3.put_object(Bucket=bucket, Key="first.py", Body=_FIRST)
    s3.put_object(Bucket=bucket, Key="second.py", Body=_SECOND)

    job_role = _make_role(ctx, iam, f"{stem}-job", "glue.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"],
         "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
        {"Effect": "Allow", "Action": ["glue:GetWorkflowRunProperties",
                                       "glue:PutWorkflowRunProperties"],
         "Resource": workflow_arn}])

    jobs = {}
    for label, key, extra in (("first", "first.py", {}), ("second", "second.py",
                                                         {"--SALT": salt})):
        jobs[label] = f"{stem}-{label}"
        glue.create_job(
            Name=jobs[label], Role=job_role, MaxCapacity=0.0625, Timeout=10,
            ExecutionProperty={"MaxConcurrentRuns": 3},
            Command={"Name": "pythonshell", "PythonVersion": "3.9",
                     "ScriptLocation": f"s3://{bucket}/{key}"},
            DefaultArguments={"--REGION": ctx.region, **extra}, Tags=_TAG)
        ctx.on_cleanup(lambda j=jobs[label]: glue.delete_job(JobName=j))

    # A standalone run of the first job proves the job role works before any workflow uses it;
    # a run refused for a role not yet usable is retried a bounded number of times.
    tries = []
    for _ in range(6):
        rid = glue.start_job_run(JobName=jobs["first"])["JobRunId"]
        assert _JOB_RUN_ID.fullmatch(rid), f"StartJobRun returned a run id of {len(rid)} characters"
        solo = _job_run_final(glue, jobs["first"], rid, ctx)
        tries.append((solo["JobRunState"], solo.get("ErrorMessage")))
        if solo["JobRunState"] == "SUCCEEDED":
            break
    assert tries[-1][0] == "SUCCEEDED", f"standalone runs of the first job ended {tries!r}"

    glue.create_workflow(Name=workflow, Tags=_TAG)
    ctx.on_cleanup(lambda: glue.delete_workflow(Name=workflow))
    ctx.on_cleanup(lambda: _settle_runs(glue, workflow))

    start = f"{stem}-start"
    glue.create_trigger(Name=start, WorkflowName=workflow, Type="EVENT",
                        EventBatchingCondition={"BatchSize": 1},
                        Actions=[{"JobName": jobs["first"]}], Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=start), "EntityNotFoundException"))
    gate = f"{stem}-gate"
    glue.create_trigger(Name=gate, WorkflowName=workflow, Type="CONDITIONAL",
                        StartOnCreation=True,
                        Predicate={"Conditions": [{"LogicalOperator": "EQUALS",
                                                   "JobName": jobs["first"],
                                                   "State": "SUCCEEDED"}]},
                        Actions=[{"JobName": jobs["second"]}], Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=gate), "EntityNotFoundException"))

    batching = glue.get_trigger(Name=start)["Trigger"].get("EventBatchingCondition")
    assert batching == {"BatchSize": 1, "BatchWindow": _DOCUMENTED_DEFAULT_WINDOW_S}, (
        f"an EVENT trigger created with BatchSize 1 and no BatchWindow reads back as {batching!r}")
    _until(ctx, lambda: glue.get_trigger(Name=gate)["Trigger"]["State"],
           lambda s: s == "ACTIVATED", f"trigger {gate} activating", 120.0)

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

    sent = set()
    runs: list = []
    for _ in range(3):  # a delivery lost to role propagation is followed by one more event
        out = events.put_events(Entries=[{"Source": _SOURCE, "DetailType": _DETAIL_TYPE,
                                          "Detail": json.dumps({"stem": stem})}])
        assert out["FailedEntryCount"] == 0, f"PutEvents refused the event: {out!r}"
        event_id = out["Entries"][0]["EventId"]
        assert _EVENT_ID.fullmatch(event_id), (
            f"PutEvents returned an event id of {len(event_id)} characters")
        sent.add(event_id)
        wait_until = time.monotonic() + min(150.0, max(5.0, (ctx.time_left() or 1500.0) - 150.0))
        runs = _runs()
        while not runs and time.monotonic() < wait_until:
            time.sleep(2.0)
            runs = _runs()
        if runs:
            break
    assert runs, f"no workflow run started after {len(sent)} matching events"
    assert _WORKFLOW_RUN_ID.fullmatch(runs[-1]["WorkflowRunId"]), (
        f"GetWorkflowRuns listed a run id of {len(runs[-1]['WorkflowRunId'])} characters")

    first_run = _until(
        ctx, lambda: glue.get_workflow_run(Name=workflow, RunId=runs[-1]["WorkflowRunId"],
                                           IncludeGraph=True)["Run"],
        lambda r: r["Status"] in ("COMPLETED", "STOPPED", "ERROR"),
        "the event-started workflow run finishing", 900.0)
    assert first_run["Status"] == "COMPLETED", (
        f"the workflow run ended {first_run['Status']!r}: {first_run.get('ErrorMessage')!r}")
    stats = first_run["Statistics"]
    counts = (stats["TotalActions"], stats["SucceededActions"], stats["FailedActions"])
    assert counts == (2, 2, 0), (
        f"the run's statistics were {stats!r}, expected two actions that both succeeded")

    props = glue.get_workflow_run_properties(
        Name=workflow, RunId=first_run["WorkflowRunId"])["RunProperties"]
    assert set(props) == {"aws:eventIds", "relay", "digest"}, f"run properties: {props!r}"
    ids = props["aws:eventIds"]
    named = set(_EVENT_ID.findall(ids))
    assert len(named) == 1 and named <= sent, (
        f"aws:eventIds is {ids!r}; a BatchSize 1 run names exactly one of the event ids "
        f"PutEvents returned ({sorted(sent)!r})")
    assert props["relay"] == ids, (
        f"the first job relayed {props['relay']!r}, not the run's aws:eventIds {ids!r}")
    want = hashlib.sha256(f"{ids}|{salt}".encode()).hexdigest()
    assert props["digest"] == want, (
        f"the second job wrote digest {props['digest']!r}, expected {want!r} from the relay")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
