"""job-run-id-scoped-to-its-application-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "job-run-id-scoped-to-its-application-rejected"
GROUP = "job-run-scoping"
SERVICES = ["emr-serverless"]

_ENDED = {"SUCCESS", "FAILED", "CANCELLED"}
_MINTED_ID = re.compile(r"[0-9a-z]{1,64}")
_PI_JOB = {
    "sparkSubmit": {
        "entryPoint": "local:///usr/lib/spark/examples/jars/spark-examples.jar",
        "entryPointArguments": ["2"],
        "sparkSubmitParameters": " ".join([
            "--class org.apache.spark.examples.SparkPi",
            "--conf spark.dynamicAllocation.enabled=false",
            "--conf spark.executor.instances=1",
            "--conf spark.driver.cores=1 --conf spark.driver.memory=2g",
            "--conf spark.executor.cores=1 --conf spark.executor.memory=2g",
        ]),
    }
}


def _refused(call):
    """The (code, message) a call is refused with; an accepted call raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call was accepted with {answer!r}")


def _wait(ctx, read, done, cap_s, what):
    """Read until done(value), at most 2 s apart, within cap_s or the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 90.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _state_of(emrs, app_id):
    try:
        return emrs.get_application(applicationId=app_id)["application"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "TERMINATED"
        raise


def _run_ids(emrs, app_id):
    found = set()
    for page in emrs.get_paginator("list_job_runs").paginate(applicationId=app_id):
        found.update(r["id"] for r in page["jobRuns"])
    return found


def _stop(ctx, emrs, app_id):
    """Stop the application if it runs, and return its settled state."""
    state = _wait(ctx, lambda: _state_of(emrs, app_id), lambda s: s not in ("CREATING", "STARTING", "STOPPING"),
                  600, "a settled application")
    if state != "STARTED":
        return state
    emrs.stop_application(applicationId=app_id)
    return _wait(ctx, lambda: _state_of(emrs, app_id), lambda s: s == "STOPPED", 600, "a stopped application")


def _remove_application(ctx, emrs, app_id):
    """Stop the application if it still runs, then delete it and wait until it is gone."""
    if _stop(ctx, emrs, app_id) != "TERMINATED":
        try:
            emrs.delete_application(applicationId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait(ctx, lambda: _state_of(emrs, app_id), lambda s: s == "TERMINATED", 300, "a deleted application")


def _end_run(ctx, emrs, app_id, run_id):
    """Cancel the run unless it has ended, and wait for its terminal state."""
    state = emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]["state"]
    if state not in _ENDED and state != "CANCELLING":
        emrs.cancel_job_run(applicationId=app_id, jobRunId=run_id)
    _wait(ctx, lambda: emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]["state"],
          lambda s: s in _ENDED, 600, "an ended job run")


def _start(emrs, request):
    """StartJobRun, retrying with backoff only while the new execution role cannot yet be assumed."""
    for attempt in range(8):
        try:
            return emrs.start_job_run(**request)["jobRunId"]
        except ClientError as exc:
            if attempt == 7 or "assume" not in exc.response["Error"].get("Message", ""):
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("StartJobRun was never accepted")


def _application(emrs, ctx, auto_start):
    return emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-scope-"),
        releaseLabel="emr-7.0.0",
        type="SPARK",
        clientToken=ctx.unique_name("scope-"),
        autoStartConfiguration={"enabled": auto_start},
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 1},
        maximumCapacity={"cpu": "8vCPU", "memory": "32GB"},
        tags={"sim2real": CHECK},
    )["applicationId"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A job run id names a run only under the application that ran it: read or cancelled under
    another application it is not found, that cancel leaves it running, and it ends in SUCCESS.

    Reference: https://docs.aws.amazon.com/emr-serverless/latest/APIReference/API_CancelJobRun.html
    """
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")

    role_name = ctx.unique_name("sim2real-emrs-scope-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "emr-serverless.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    owner = _application(emrs, ctx, auto_start=True)
    ctx.on_cleanup(lambda: _remove_application(ctx, emrs, owner))
    other = _application(emrs, ctx, auto_start=False)
    ctx.on_cleanup(lambda: _remove_application(ctx, emrs, other))
    for label, app_id in (("owning", owner), ("other", other)):
        assert isinstance(app_id, str) and _MINTED_ID.fullmatch(app_id), (
            f"the {label} application id is not 1-64 lowercase letters or digits: {app_id!r}"
        )
    assert owner != other, "two CreateApplication calls returned the same application id"
    for app_id in (owner, other):
        _wait(ctx, lambda a=app_id: _state_of(emrs, a), lambda s: s == "CREATED", 300, "a CREATED application")

    run_id = _start(emrs, {"applicationId": owner, "clientToken": ctx.unique_name("pi-"),
                           "executionRoleArn": role_arn, "jobDriver": _PI_JOB, "name": "scoped-pi"})
    ctx.on_cleanup(lambda: _end_run(ctx, emrs, owner, run_id))
    assert isinstance(run_id, str) and _MINTED_ID.fullmatch(run_id), (
        f"the job run id is not 1-64 lowercase letters or digits: {run_id!r}"
    )
    assert run_id not in (owner, other), "the job run id equals an application id"

    mine = emrs.get_job_run(applicationId=owner, jobRunId=run_id)["jobRun"]
    assert (mine["jobRunId"], mine["applicationId"]) == (run_id, owner), (
        f"the owning application read back run {mine['jobRunId']!r} of application {mine['applicationId']!r}"
    )

    code, message = _refused(lambda: emrs.get_job_run(applicationId=other, jobRunId=run_id))
    assert (code, message) == ("ResourceNotFoundException", "Job Run with given ID doesn't exist"), (
        f"reading the run under another application was refused with {code!r}: {message!r}"
    )
    code, message = _refused(lambda: emrs.cancel_job_run(applicationId=other, jobRunId=run_id))
    assert (code, message) == ("ResourceNotFoundException", "Job Run with given ID doesn't exist"), (
        f"cancelling the run under another application was refused with {code!r}: {message!r}"
    )
    others = _run_ids(emrs, other)
    assert others == set(), f"the application that ran nothing lists job runs {sorted(others)!r}"

    final = _wait(ctx, lambda: emrs.get_job_run(applicationId=owner, jobRunId=run_id)["jobRun"],
                  lambda r: r["state"] in _ENDED, 1200, "an ended job run")
    assert final["state"] == "SUCCESS", (
        f"after the refused cancel the run ended {final['state']!r}: {final.get('stateDetails')!r}"
    )
    listed = _run_ids(emrs, owner)
    assert listed == {run_id}, f"the owning application lists runs {sorted(listed)!r}, expected only its own"
    other_state = _state_of(emrs, other)
    assert other_state == "CREATED", f"the application that ran nothing moved to {other_state!r}"
    # The owning application is stopped here, so its teardown only deletes it.
    _stop(ctx, emrs, owner)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
