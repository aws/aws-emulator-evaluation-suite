"""workflow-run-stop-halts-live-run-and-rejects-second-stop."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workflow-run-stop-halts-live-run-and-rejects-second-stop"
GROUP = "workflow-run-control"
SERVICES = ["glue", "iam", "logs", "s3"]

# The job sleeps far longer than the check waits, so the run is still live when it is stopped.
_SCRIPT = b"import time\ntime.sleep(600)\n"
_WORKFLOW_RUN_TERMINAL = {"COMPLETED", "STOPPED", "ERROR"}
_JOB_LOG_GROUPS = ("/aws-glue/python-jobs/output", "/aws-glue/python-jobs/error")
_JOB_RUN_TERMINAL = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR", "EXPIRED"}


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, shortened to what the runner leaves the check, keeping a margin for cleanup."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _poll(read, done, budget_s: float, what: str):
    """Re-read until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make_role(ctx, iam, bucket: str) -> str:
    """A role Glue may assume that reads the script bucket and writes Glue's own log groups."""
    name = ctx.unique_name("sim2real-behav-gluewfstop-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real workflow stop check", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="script-and-logs",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-and-logs"),
        "NoSuchEntity"))
    return arn


def _make_bucket(ctx, s3, bucket: str) -> None:
    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="sleep.py", Body=_SCRIPT)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="sleep.py"),
                             "NoSuchKey", "NoSuchBucket"))


def _stop_job_runs_and_delete(ctx, glue, job: str) -> None:
    """Stop the job's live runs, wait until each is terminal, then delete the job."""
    runs = glue.get_job_runs(JobName=job)["JobRuns"]
    live = [r["Id"] for r in runs if r["JobRunState"] not in _JOB_RUN_TERMINAL]
    if live:
        glue.batch_stop_job_run(JobName=job, JobRunIds=live)
    _poll(lambda: {r["Id"]: r["JobRunState"] for r in glue.get_job_runs(JobName=job)["JobRuns"]},
          lambda states: all(s in _JOB_RUN_TERMINAL for s in states.values()),
          _budget_s(ctx, 120), "job runs of the stopped workflow")
    glue.delete_job(JobName=job)


def _delete_run_streams(logs, run_ids: list) -> None:
    """Delete the log streams Glue wrote for these job runs, which are named by run id."""
    for group in _JOB_LOG_GROUPS:
        for run_id in run_ids:
            try:
                streams = logs.describe_log_streams(
                    logGroupName=group, logStreamNamePrefix=run_id)["logStreams"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    continue
                raise
            for stream in streams:
                _teardown(lambda n=stream["logStreamName"], g=group: logs.delete_log_stream(
                    logGroupName=g, logStreamName=n), "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Stopping a live workflow run moves it to STOPPED and halts its job run; once stopped,
    a second stop of the same run is refused as an illegal workflow state.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-behav-gluewf-").lower()
    # The role exists before the bucket, so it has propagated by the time Glue first assumes it.
    role_arn = _make_role(ctx, iam, bucket)
    _make_bucket(ctx, s3, bucket)

    # Runs after the job's runs are terminal, so their log output is complete.
    run_ids: list = []
    ctx.on_cleanup(lambda: _delete_run_streams(logs, run_ids))

    job = ctx.unique_name("sim2real-behav-wfstop-job-")
    glue.create_job(
        Name=job, Role=role_arn,
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/sleep.py"},
        MaxCapacity=0.0625, Timeout=15, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _stop_job_runs_and_delete(ctx, glue, job),
                             "EntityNotFoundException"))

    workflow = ctx.unique_name("sim2real-behav-wfstop-")
    glue.create_workflow(Name=workflow, Description="sim2real workflow stop check",
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_workflow(Name=workflow),
                             "EntityNotFoundException"))

    trigger = ctx.unique_name("sim2real-behav-wfstop-start-")
    glue.create_trigger(Name=trigger, WorkflowName=workflow, Type="ON_DEMAND",
                        Actions=[{"JobName": job}], Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=trigger),
                             "EntityNotFoundException"))

    run_id = glue.start_workflow_run(Name=workflow)["RunId"]
    # A workflow run id is "wr_" and 64 lowercase hex digits, within the model's 1..255 length.
    assert re.fullmatch(r"wr_[0-9a-f]{64}", run_id), (
        f"StartWorkflowRun returned a RunId of length {len(run_id)} not shaped wr_<64 hex>"
    )

    # The job run exists once the trigger has fired; the stop must land on a live job run.
    job_runs = _poll(lambda: glue.get_job_runs(JobName=job)["JobRuns"], bool,
                     _budget_s(ctx, 60), "a job run started by the workflow trigger")
    run_ids.extend(r["Id"] for r in job_runs)
    assert len(job_runs) == 1, f"the trigger started {len(job_runs)} job runs, expected 1"
    assert job_runs[0].get("TriggerName") == trigger, (
        f"the job run names trigger {job_runs[0].get('TriggerName')!r}, not the workflow's own"
    )

    glue.stop_workflow_run(Name=workflow, RunId=run_id)

    stopped = _poll(lambda: glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"],
                    lambda r: r["Status"] in _WORKFLOW_RUN_TERMINAL,
                    _budget_s(ctx, 240), "the stopped workflow run")
    assert stopped["Status"] == "STOPPED", (
        f"a stopped run reached {stopped['Status']!r}, expected 'STOPPED'"
    )
    assert stopped["WorkflowRunId"] == run_id, "the run read back is not the run that was stopped"
    assert "CompletedOn" in stopped, f"a stopped run carries no CompletedOn: {sorted(stopped)!r}"
    stats = stopped["Statistics"]
    counts = {k: stats[k] for k in ("TotalActions", "StoppedActions", "SucceededActions",
                                    "FailedActions", "RunningActions")}
    assert counts == {"TotalActions": 1, "StoppedActions": 1, "SucceededActions": 0,
                      "FailedActions": 0, "RunningActions": 0}, (
        f"a run whose one job was stopped reports statistics {counts!r}"
    )

    job_state = _poll(lambda: glue.get_job_runs(JobName=job)["JobRuns"][0]["JobRunState"],
                      lambda s: s in _JOB_RUN_TERMINAL, _budget_s(ctx, 120),
                      "the job run of the stopped workflow")
    assert job_state == "STOPPED", f"the stopped workflow's job run ended {job_state!r}"

    got = _refusal(lambda: glue.stop_workflow_run(Name=workflow, RunId=run_id))
    assert got == ("IllegalWorkflowStateException", "Cannot stop an already stopped workflow"), (
        f"a second stop of a stopped run answered {got!r}"
    )

    after = glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"]
    assert (after["Status"], after["Statistics"]) == ("STOPPED", stats), (
        f"the refused stop changed the run to {after['Status']!r} {after['Statistics']!r}"
    )
    listed = {r["WorkflowRunId"]: r["Status"]
              for r in glue.get_workflow_runs(Name=workflow)["Runs"]}
    assert listed == {run_id: "STOPPED"}, f"the workflow lists runs {listed!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
