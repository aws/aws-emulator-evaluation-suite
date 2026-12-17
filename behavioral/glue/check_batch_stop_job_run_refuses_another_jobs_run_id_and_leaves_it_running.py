"""batch-stop-job-run-refuses-another-jobs-run-id-and-leaves-it-running."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-stop-job-run-refuses-another-jobs-run-id-and-leaves-it-running"
GROUP = "partial-batch"
SERVICES = ["glue"]

_SCRIPT = b"import time\nprint('holding')\ntime.sleep(300)\n"
_FINISHED = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR", "EXPIRED"}
_SHELL_LOGS = ("/aws-glue/python-jobs/output", "/aws-glue/python-jobs/error")
_RUN_ID = re.compile(r"jr_[0-9a-f]{64}")


def _teardown(undo, *not_found: str):
    """A cleanup calling ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _state(glue, job: str, run_id: str) -> str:
    return glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]


def _poll_state(glue, job: str, run_id: str, wanted, label: str, budget_s: float) -> str:
    """Read the run's state until ``wanted(state)``; raise naming ``label`` past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        state = _state(glue, job, run_id)
        if wanted(state):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {state!r} after {budget_s:.0f} s")
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60))


def _halt(glue, logs, job: str, run_id: str) -> None:
    """End the run if it is still live, wait for its final state, then drop its log streams."""
    if _state(glue, job, run_id) not in _FINISHED | {"STOPPING"}:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _poll_state(glue, job, run_id, lambda s: s in _FINISHED, f"halting {job}", 240)
    for group in _SHELL_LOGS:
        _teardown(
            lambda g=group: logs.delete_log_stream(logGroupName=g, logStreamName=run_id),
            "ResourceNotFoundException",
        )()


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-gstopx-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="hold.py", Body=_SCRIPT)
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="hold.py"), "NoSuchBucket")
    )
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    """A Glue service role allowed to read the held script and write python-shell logs only."""
    name = ctx.unique_name("sim2real-gstopx-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    groups = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/python-jobs/*"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/hold.py"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [groups, f"{groups}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="hold-run", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="hold-run"), "NoSuchEntity"
    ))
    return arn


def _make_job(ctx, glue, role: str, bucket: str) -> str:
    job = ctx.unique_name("sim2real-gstopx-")
    glue.create_job(
        Name=job,
        Role=role,
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/hold.py"},
        MaxCapacity=0.0625,
        MaxRetries=0,
        Timeout=10,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    return job


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A stop batch for one job that names another job's live run id refuses that entry as not
    found and leaves the other run going, while the job's own run in the batch is stopped.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = _make_bucket(ctx, s3)
    role = _make_role(ctx, iam, bucket)
    named = _make_job(ctx, glue, role, bucket)
    other = _make_job(ctx, glue, role, bucket)

    named_run = glue.start_job_run(JobName=named)["JobRunId"]
    ctx.on_cleanup(lambda rid=named_run: _halt(glue, logs, named, rid))
    assert _RUN_ID.fullmatch(named_run), f"StartJobRun returned a run id shaped {named_run!r}"
    other_run = glue.start_job_run(JobName=other)["JobRunId"]
    ctx.on_cleanup(lambda rid=other_run: _halt(glue, logs, other, rid))
    assert _RUN_ID.fullmatch(other_run), f"StartJobRun returned a run id shaped {other_run!r}"

    live = lambda s: s == "RUNNING" or s in _FINISHED  # noqa: E731
    for job, rid in ((named, named_run), (other, other_run)):
        reached = _poll_state(glue, job, rid, live, f"{job} reaching RUNNING", _budget(ctx, 240))
        assert reached == "RUNNING", f"a holding run of {job!r} ended {reached!r} before any stop"

    answer = glue.batch_stop_job_run(JobName=named, JobRunIds=[other_run, named_run])

    submitted = answer.get("SuccessfulSubmissions")
    assert submitted == [{"JobName": named, "JobRunId": named_run}], (
        f"only the named job's own run should be submitted for stopping; got {submitted!r}"
    )
    errors = answer.get("Errors")
    assert isinstance(errors, list) and len(errors) == 1, (
        f"one error entry was expected, for the other job's run id; got {errors!r}"
    )
    entry = errors[0]
    assert (entry.get("JobName"), entry.get("JobRunId")) == (named, other_run), (
        "the error entry should name the requested job and the foreign run id; it names "
        f"{entry.get('JobName')!r} and a run id of {len(entry.get('JobRunId') or '')} characters"
    )
    detail = entry.get("ErrorDetail") or {}
    assert (detail.get("ErrorCode"), detail.get("ErrorMessage")) == (
        "EntityNotFoundException", "Job Run not found."
    ), f"the foreign run id was refused with {detail!r}"

    untouched = _state(glue, other, other_run)
    assert untouched == "RUNNING", (
        f"the other job's run is {untouched!r} after a stop batch for a different job"
    )
    hidden = _refusal(lambda: glue.get_job_run(JobName=named, RunId=other_run))
    assert hidden == (
        "EntityNotFoundException", "Job run not found for the given job name and runId."
    ), f"reading the other job's run under the named job gave {hidden!r}"

    stopped = _poll_state(glue, named, named_run, lambda s: s in _FINISHED,
                          "the submitted run finishing", _budget(ctx, 240))
    assert stopped == "STOPPED", f"the submitted run ended {stopped!r}, not 'STOPPED'"

    control = glue.batch_stop_job_run(JobName=other, JobRunIds=[other_run])
    assert control.get("SuccessfulSubmissions") == [{"JobName": other, "JobRunId": other_run}], (
        f"stopping the run under its own job was not accepted: {control!r}"
    )
    assert not control.get("Errors"), f"stopping the run under its own job erred: {control!r}"
    ended = _poll_state(glue, other, other_run, lambda s: s in _FINISHED,
                        "the other run finishing", _budget(ctx, 240))
    assert ended == "STOPPED", f"the other run, stopped under its own job, ended {ended!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
