"""failed-branch-withholds-the-and-join-while-any-and-failed-triggers-fire."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failed-branch-withholds-the-and-join-while-any-and-failed-triggers-fire"
GROUP = "workflows"
SERVICES = ["glue", "s3"]

_TAG = {"sim2real": "workflow-failed-branch"}
_FINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")
_JOB_RUN_ID = re.compile(r"jr_[0-9a-f]{64}")
_WORKFLOW_RUN_ID = re.compile(r"wr_[0-9a-f]{64}")

# Writes --ADD plus the integers stored at each key in --INPUTS ("-" for none) to --OUT, in the
# same bucket;
# with --FAIL yes it raises before writing anything, so its run ends FAILED.
_SUMMER = b"""import sys
import boto3

argv = sys.argv[1:]
opts = {a: b for a, b in zip(argv, argv[1:]) if a.startswith('--') and not b.startswith('--')}
if opts.get('--FAIL') == 'yes':
    raise RuntimeError('this branch is configured to fail')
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


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """When one of two parallel jobs FAILS, the AND trigger never starts the join job, while in the
    same run an ANY trigger over the same jobs and a trigger on the FAILED state both fire; the
    run ends COMPLETED, and S3 holds their objects and no join object.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/about-triggers.html
    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_Condition.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    stem = ctx.unique_name("sim2real-xsvc-gfail-")
    seed = 13 + sum(stem.encode()) % 70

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
        "steady": {"--ADD": str(seed * 3), "--INPUTS": "-", "--OUT": "out/steady"},
        "broken": {"--ADD": str(seed * 4), "--INPUTS": "-", "--OUT": "out/broken",
                   "--FAIL": "yes"},
        "join": {"--ADD": "1", "--INPUTS": "out/steady,out/broken", "--OUT": "out/join"},
        "either": {"--ADD": "2", "--INPUTS": "out/steady", "--OUT": "out/either"},
        "rescue": {"--ADD": str(seed), "--INPUTS": "-", "--OUT": "out/rescue"},
    }
    jobs = {}
    for label, args in plan.items():
        jobs[label] = f"{stem}-{label}"
        glue.create_job(Name=jobs[label], Role=role_arn, MaxCapacity=0.0625, Timeout=10,
                        MaxRetries=0, ExecutionProperty={"MaxConcurrentRuns": 3},
                        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                                 "ScriptLocation": f"s3://{bucket}/code/summer.py"},
                        DefaultArguments={"--REGION": ctx.region, "--BUCKET": bucket, **args},
                        Tags=_TAG)
        ctx.on_cleanup(lambda j=jobs[label]: glue.delete_job(JobName=j))

    # A standalone run, writing elsewhere, proves the role is usable before the workflow runs.
    outcomes = []
    for _ in range(6):
        rid = glue.start_job_run(JobName=jobs["steady"],
                                 Arguments={"--OUT": "out/warm"})["JobRunId"]
        assert _JOB_RUN_ID.fullmatch(rid), f"StartJobRun returned a run id of {len(rid)} characters"
        solo = _until(ctx,
                      lambda r=rid: glue.get_job_run(JobName=jobs["steady"], RunId=r)["JobRun"],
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
                        Actions=[{"JobName": jobs["steady"]}, {"JobName": jobs["broken"]}])
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=start), "EntityNotFoundException"))

    def _on(job: str, state: str) -> dict:
        return {"LogicalOperator": "EQUALS", "JobName": jobs[job], "State": state}

    gates = {
        "join": {"Logical": "AND", "Conditions": [_on("steady", "SUCCEEDED"),
                                                  _on("broken", "SUCCEEDED")]},
        "either": {"Logical": "ANY", "Conditions": [_on("steady", "SUCCEEDED"),
                                                    _on("broken", "SUCCEEDED")]},
        "rescue": {"Conditions": [_on("broken", "FAILED")]},
    }
    for action, predicate in gates.items():
        gate = f"{stem}-to-{action}"
        glue.create_trigger(Name=gate, WorkflowName=workflow, Type="CONDITIONAL",
                            StartOnCreation=True, Predicate=predicate, Tags=_TAG,
                            Actions=[{"JobName": jobs[action]}])
        ctx.on_cleanup(_teardown(lambda g=gate: glue.delete_trigger(Name=g),
                                 "EntityNotFoundException"))
        _until(ctx, lambda g=gate: glue.get_trigger(Name=g)["Trigger"]["State"],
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
    assert (stats["SucceededActions"], stats["FailedActions"]) == (3, 1), (
        f"the run's statistics were {stats!r}, expected three succeeded actions and one failed")

    runs = {n["Name"]: n["JobDetails"].get("JobRuns", []) for n in done["Graph"]["Nodes"]
            if n["Type"] == "JOB"}
    states = {name: [r["JobRunState"] for r in rs] for name, rs in runs.items()}
    assert states == {jobs["steady"]: ["SUCCEEDED"], jobs["broken"]: ["FAILED"],
                      jobs["join"]: [], jobs["either"]: ["SUCCEEDED"],
                      jobs["rescue"]: ["SUCCEEDED"]}, f"job runs in the run: {states!r}"

    got = {k: _read(s3, bucket, plan[k]["--OUT"]) for k in ("steady", "either", "rescue")}
    assert got == {"steady": str(seed * 3), "either": str(seed * 3 + 2), "rescue": str(seed)}, (
        f"the jobs wrote {got!r} for seed {seed}")
    def _assert_unwritten(label: str) -> None:
        try:
            s3.head_object(Bucket=bucket, Key=plan[label]["--OUT"])
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            assert status == 404, f"reading the {label} object answered HTTP {status}"
        else:
            raise AssertionError(f"the {label} job wrote {plan[label]['--OUT']!r}, but it never "
                                 f"should have run to completion in this run")

    _assert_unwritten("broken")
    _assert_unwritten("join")

    # The FAILED outcome reached the rescue trigger after `lag` seconds on this same wiring; the
    # join stays unstarted over three reads spread across at least three times that lag.
    lag = (runs[jobs["rescue"]][0]["StartedOn"]
           - runs[jobs["broken"]][0]["CompletedOn"]).total_seconds()
    hold = max(15.0, 3 * lag)
    left = ctx.time_left()
    assert left is None or left - 120.0 > hold, (
        f"{left!r} s remain, too few to hold the join's absence for {hold:.0f} s")
    for _ in range(3):
        time.sleep(hold / 3)
        again = glue.get_workflow_run(Name=workflow, RunId=run_id, IncludeGraph=True)["Run"]
        join_runs = [r["JobRunState"] for n in again["Graph"]["Nodes"]
                     if n["Name"] == jobs["join"] for r in n["JobDetails"].get("JobRuns", [])]
        assert (again["Status"], join_runs) == ("COMPLETED", []), (
            f"after the run completed it read {again['Status']!r} with join runs {join_runs!r}")
        listed = glue.get_job_runs(JobName=jobs["join"])["JobRuns"]
        assert listed == [], f"the join job lists {len(listed)} runs; it never should have run"
        _assert_unwritten("join")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
