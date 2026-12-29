"""and-conditional-trigger-starts-its-join-job-after-both-branches-succeed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "and-conditional-trigger-starts-its-join-job-after-both-branches-succeed"
GROUP = "workflows"
SERVICES = ["glue", "s3"]

_TAG = {"sim2real": "workflow-and-fan-in"}
_FINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")
_JOB_RUN_ID = re.compile(r"jr_[0-9a-f]{64}")
_WORKFLOW_RUN_ID = re.compile(r"wr_[0-9a-f]{64}")

# Writes --ADD plus the integers stored at each key in --INPUTS ("-" for none) to --OUT, in the
# same bucket.
_SUMMER = b"""import sys
import boto3

argv = sys.argv[1:]
opts = {a: b for a, b in zip(argv, argv[1:]) if a.startswith('--') and not b.startswith('--')}
s3 = boto3.client('s3', region_name=opts['--REGION'])
bucket = opts['--BUCKET']
total = int(opts['--ADD'])
for key in [k for k in opts['--INPUTS'].split(',') if k != '-']:
    total += int(s3.get_object(Bucket=bucket, Key=key)['Body'].read())
s3.put_object(Bucket=bucket, Key=opts['--OUT'], Body=str(total).encode())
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


def _quiesce(glue, workflow: str) -> None:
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


def _read(s3, bucket: str, key: str) -> str:
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CONDITIONAL trigger with Logical AND over two parallel jobs starts the join job only once
    both SUCCEEDED: the join sums the objects both wrote to S3 and the workflow run ends COMPLETED.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/about-triggers.html
    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_Predicate.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    stem = ctx.unique_name("sim2real-xsvc-gfan-")
    seed = 11 + sum(stem.encode()) % 80

    bucket = f"{stem}-data".lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": _TAG["sim2real"]}]})
    s3.put_object(Bucket=bucket, Key="code/summer.py", Body=_SUMMER)

    role = f"{stem}-job"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role)}",
                        role_arn), f"CreateRole returned an ARN of {len(role_arn)} characters"
    iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/out/*"},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents"],
             "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:"
                         "log-group:/aws-glue/*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="grant"),
                             "NoSuchEntity"))

    plan = {
        "left": {"--ADD": str(seed * 5), "--INPUTS": "-", "--OUT": "out/left"},
        "right": {"--ADD": str(seed * 7), "--INPUTS": "-", "--OUT": "out/right"},
        "join": {"--ADD": "1", "--INPUTS": "out/left,out/right", "--OUT": "out/join"},
    }
    jobs = {}
    for label, args in plan.items():
        jobs[label] = f"{stem}-{label}"
        glue.create_job(Name=jobs[label], Role=role_arn, MaxCapacity=0.0625, Timeout=10,
                        ExecutionProperty={"MaxConcurrentRuns": 3},
                        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                                 "ScriptLocation": f"s3://{bucket}/code/summer.py"},
                        DefaultArguments={"--REGION": ctx.region, "--BUCKET": bucket, **args},
                        Tags=_TAG)
        ctx.on_cleanup(lambda j=jobs[label]: glue.delete_job(JobName=j))

    # A standalone run, writing elsewhere, proves the role is usable before the workflow runs.
    outcomes = []
    for _ in range(6):
        rid = glue.start_job_run(JobName=jobs["left"], Arguments={"--OUT": "out/warm"})["JobRunId"]
        assert _JOB_RUN_ID.fullmatch(rid), f"StartJobRun returned a run id of {len(rid)} characters"
        solo = _until(ctx, lambda r=rid: glue.get_job_run(JobName=jobs["left"], RunId=r)["JobRun"],
                      lambda r: r["JobRunState"] in _FINAL, "the standalone job run finishing",
                      600.0)
        outcomes.append((solo["JobRunState"], solo.get("ErrorMessage")))
        if solo["JobRunState"] == "SUCCEEDED":
            break
    assert outcomes[-1][0] == "SUCCEEDED", f"standalone runs of the job ended {outcomes!r}"

    workflow = f"{stem}-wf"
    glue.create_workflow(Name=workflow, Tags=_TAG)
    ctx.on_cleanup(lambda: glue.delete_workflow(Name=workflow))
    ctx.on_cleanup(lambda: _quiesce(glue, workflow))

    start = f"{stem}-start"
    glue.create_trigger(Name=start, WorkflowName=workflow, Type="ON_DEMAND", Tags=_TAG,
                        Actions=[{"JobName": jobs["left"]}, {"JobName": jobs["right"]}])
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=start), "EntityNotFoundException"))
    gate = f"{stem}-both"
    glue.create_trigger(
        Name=gate, WorkflowName=workflow, Type="CONDITIONAL", StartOnCreation=True, Tags=_TAG,
        Predicate={"Logical": "AND", "Conditions": [
            {"LogicalOperator": "EQUALS", "JobName": jobs["left"], "State": "SUCCEEDED"},
            {"LogicalOperator": "EQUALS", "JobName": jobs["right"], "State": "SUCCEEDED"}]},
        Actions=[{"JobName": jobs["join"]}])
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=gate), "EntityNotFoundException"))
    _until(ctx, lambda: glue.get_trigger(Name=gate)["Trigger"]["State"],
           lambda s: s == "ACTIVATED", f"trigger {gate} activating", 120.0)

    run_id = glue.start_workflow_run(Name=workflow)["RunId"]
    assert _WORKFLOW_RUN_ID.fullmatch(run_id), (
        f"StartWorkflowRun returned a run id of {len(run_id)} characters")
    done = _until(
        ctx, lambda: glue.get_workflow_run(Name=workflow, RunId=run_id, IncludeGraph=True)["Run"],
        lambda r: r["Status"] in ("COMPLETED", "STOPPED", "ERROR"),
        "the workflow run finishing", 900.0)
    assert done["Status"] == "COMPLETED", (
        f"the workflow run ended {done['Status']!r}: {done.get('ErrorMessage')!r}")
    stats = done["Statistics"]
    counts = (stats["TotalActions"], stats["SucceededActions"], stats["FailedActions"])
    assert counts == (3, 3, 0), (
        f"the run's statistics were {stats!r}, expected three actions that all succeeded")

    runs = {n["Name"]: n["JobDetails"]["JobRuns"] for n in done["Graph"]["Nodes"]
            if n["Type"] == "JOB"}
    states = {name: [r["JobRunState"] for r in rs] for name, rs in runs.items()}
    assert states == {jobs[k]: ["SUCCEEDED"] for k in plan}, f"job runs in the run: {states!r}"
    joined_at = runs[jobs["join"]][0]["StartedOn"]
    for branch in ("left", "right"):
        ended = runs[jobs[branch]][0]["CompletedOn"]
        assert joined_at >= ended, (
            f"the join job started at {joined_at!r}, before the {branch} branch completed at "
            f"{ended!r}")

    got = {k: _read(s3, bucket, plan[k]["--OUT"]) for k in plan}
    assert got == {"left": str(seed * 5), "right": str(seed * 7), "join": str(seed * 12 + 1)}, (
        f"the jobs wrote {got!r} for seed {seed}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
