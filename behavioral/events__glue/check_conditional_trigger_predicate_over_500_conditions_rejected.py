"""conditional-trigger-predicate-over-500-conditions-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "conditional-trigger-predicate-over-500-conditions-rejected"
GROUP = "eventing"
SERVICES = ["events", "glue"]

_TAG = {"sim2real": "predicate-condition-bound"}
_SOURCE = "sim2real.predicate-condition-bound"
_DETAIL_TYPE = "sim2real.PredicateConditionBound"
_MAX_CONDITIONS = 500
# The largest predicate of this shape whose CreateTrigger request stays under the size bound.
_FITTING_CONDITIONS = 400
_JOB_RUN_ID = re.compile(r"jr_[0-9a-f]{64}")
_WORKFLOW_RUN_ID = re.compile(r"wr_[0-9a-f]{64}")

# Each job records, under its own key, that it ran inside the workflow run that started it.
_MARKER = b"""import sys
import boto3

opts = dict(zip(sys.argv[1::2], sys.argv[2::2]))
if opts.get('--WORKFLOW_RUN_ID'):
    boto3.client('glue', region_name=opts['--REGION']).put_workflow_run_properties(
        Name=opts['--WORKFLOW_NAME'], RunId=opts['--WORKFLOW_RUN_ID'],
        RunProperties={opts['--KEY']: opts['--MARK']})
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
    """CreateTrigger refuses 501 conditions on the 500 bound and 500 on its request size, creating
    nothing; 400 are kept whole, and once narrowed to the condition on the job an EventBridge event
    starts, the trigger fires in that run, which ends COMPLETED with both jobs.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_Predicate.html
    Reference: https://docs.aws.amazon.com/glue/latest/dg/starting-workflow-eventbridge.html
    """
    glue = ctx.client("glue")
    events = ctx.client("events")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    stem = ctx.unique_name("sim2real-xsvc-evpc-")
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

    jobs = {}
    for label in ("upstream", "downstream"):
        jobs[label] = f"{stem}-{label}"
        glue.create_job(Name=jobs[label], Role=job_role, MaxCapacity=0.0625, Timeout=10,
                        ExecutionProperty={"MaxConcurrentRuns": 3},
                        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                                 "ScriptLocation": f"s3://{bucket}/marker.py"},
                        DefaultArguments={"--REGION": ctx.region, "--MARK": mark,
                                          "--KEY": label}, Tags=_TAG)
        ctx.on_cleanup(lambda j=jobs[label]: glue.delete_job(JobName=j))

    # A standalone run proves the job role is usable before the workflow depends on it.
    outcomes = []
    for _ in range(6):
        rid = glue.start_job_run(JobName=jobs["upstream"])["JobRunId"]
        assert _JOB_RUN_ID.fullmatch(rid), f"StartJobRun returned a run id of {len(rid)} characters"
        solo = _until(
            ctx, lambda r=rid: glue.get_job_run(JobName=jobs["upstream"], RunId=r)["JobRun"],
            lambda r: r["JobRunState"] in ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"),
            "the standalone job run finishing", 600.0)
        outcomes.append((solo["JobRunState"], solo.get("ErrorMessage")))
        if solo["JobRunState"] == "SUCCEEDED":
            break
    assert outcomes[-1][0] == "SUCCEEDED", f"standalone runs of the job ended {outcomes!r}"

    glue.create_workflow(Name=workflow, Tags=_TAG)
    ctx.on_cleanup(lambda: glue.delete_workflow(Name=workflow))
    ctx.on_cleanup(lambda: _quiesce(glue, workflow))

    start = f"{stem}-start"
    glue.create_trigger(Name=start, WorkflowName=workflow, Type="EVENT",
                        EventBatchingCondition={"BatchSize": 1},
                        Actions=[{"JobName": jobs["upstream"]}], Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=start), "EntityNotFoundException"))

    # One condition names the job the start trigger runs; the rest name jobs that never run.
    live = {"LogicalOperator": "EQUALS", "JobName": jobs["upstream"], "State": "SUCCEEDED"}
    idle = [{"LogicalOperator": "EQUALS", "JobName": f"i{i:03d}", "State": "SUCCEEDED"}
            for i in range(_MAX_CONDITIONS)]
    over = [live] + idle
    at_limit = over[:_MAX_CONDITIONS]
    fitting = over[:_FITTING_CONDITIONS]
    gate = f"{stem}-gate"
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=gate), "EntityNotFoundException"))
    got = _refusal(lambda: glue.create_trigger(
        Name=gate, WorkflowName=workflow, Type="CONDITIONAL", StartOnCreation=True,
        Predicate={"Logical": "ANY", "Conditions": over},
        Actions=[{"JobName": jobs["downstream"]}], Tags=_TAG))
    listed = ", ".join(
        f"Condition(logicalOperator=EQUALS, jobName={c['JobName']}, state=SUCCEEDED, "
        f"crawlerName=null, crawlState=null)" for c in over)
    expected = ("ValidationException",
                f"1 validation error detected: Value '[{listed}]' at 'predicate.conditions' "
                f"failed to satisfy constraint: Member must have length less than or equal to "
                f"{_MAX_CONDITIONS}")
    assert got == expected, (
        f"a predicate of {len(over)} conditions was refused with {got[0]!r} and a message of "
        f"{len(got[1])} characters ending {got[1][-160:]!r}; expected {len(expected[1])} ending "
        f"{expected[1][-160:]!r}")
    absent = _refusal(lambda: glue.get_trigger(Name=gate))
    assert absent[0] == "EntityNotFoundException", (
        f"the refused trigger must not exist; GetTrigger answered {absent!r}")

    # At the count bound the request is still refused, by its size.
    sized = _refusal(lambda: glue.create_trigger(
        Name=gate, WorkflowName=workflow, Type="CONDITIONAL", StartOnCreation=True,
        Predicate={"Logical": "ANY", "Conditions": at_limit},
        Actions=[{"JobName": jobs["downstream"]}], Tags=_TAG))
    assert sized == ("InvalidInputException", "Request size limit exceeded"), (
        f"a predicate of {len(at_limit)} conditions was refused with {sized!r}")
    absent = _refusal(lambda: glue.get_trigger(Name=gate))
    assert absent[0] == "EntityNotFoundException", (
        f"the trigger refused for its size must not exist; GetTrigger answered {absent!r}")

    glue.create_trigger(Name=gate, WorkflowName=workflow, Type="CONDITIONAL",
                        StartOnCreation=True,
                        Predicate={"Logical": "ANY", "Conditions": fitting},
                        Actions=[{"JobName": jobs["downstream"]}], Tags=_TAG)
    kept = glue.get_trigger(Name=gate)["Trigger"]["Predicate"]["Conditions"]
    assert sorted(c["JobName"] for c in kept) == sorted(c["JobName"] for c in fitting), (
        f"the {len(fitting)}-condition predicate reads back {len(kept)} conditions")
    # A run waits on every job a predicate names, so the gate keeps only the job that runs.
    _until(ctx, lambda: glue.get_trigger(Name=gate)["Trigger"]["State"],
           lambda s: s == "ACTIVATED", f"trigger {gate} activating", 120.0)
    glue.update_trigger(Name=gate, TriggerUpdate={
        "Predicate": {"Conditions": [live]}, "Actions": [{"JobName": jobs["downstream"]}]})
    # The update is applied once the trigger is ACTIVATED again; a run must not start before it.
    updated = _until(ctx, lambda: glue.get_trigger(Name=gate)["Trigger"],
                     lambda t: t["State"] == "ACTIVATED", f"trigger {gate} reactivating", 120.0)
    narrowed = updated["Predicate"]["Conditions"]
    assert [c["JobName"] for c in narrowed] == [jobs["upstream"]], (
        f"the narrowed predicate reads back {len(narrowed)} conditions")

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
        "the event-started workflow run finishing", budget_s=900.0)
    assert done["Status"] == "COMPLETED", (
        f"the workflow run ended {done['Status']!r}: {done.get('ErrorMessage')!r}")
    stats = done["Statistics"]
    assert (stats["TotalActions"], stats["SucceededActions"]) == (2, 2), (
        f"the run's statistics were {stats!r}, expected both jobs to run and succeed")
    props = glue.get_workflow_run_properties(
        Name=workflow, RunId=done["WorkflowRunId"])["RunProperties"]
    assert (props.get("upstream"), props.get("downstream")) == (mark, mark), (
        f"the run's properties were {props!r}; both jobs must have recorded {mark!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
