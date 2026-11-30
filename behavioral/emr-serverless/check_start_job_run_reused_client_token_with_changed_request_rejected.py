"""start-job-run-reused-client-token-with-changed-request-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-job-run-reused-client-token-with-changed-request-rejected"
GROUP = "job-run-idempotency"
SERVICES = ["emr-serverless"]

_TERMINAL_RUN = ("SUCCESS", "FAILED", "CANCELLED")
_SPARK_PI = {
    "sparkSubmit": {
        "entryPoint": "local:///usr/lib/spark/examples/jars/spark-examples.jar",
        "entryPointArguments": ["1"],
        "sparkSubmitParameters": "--class org.apache.spark.examples.SparkPi "
        "--conf spark.executor.instances=1 --conf spark.executor.cores=1 "
        "--conf spark.executor.memory=2g --conf spark.driver.cores=1 "
        "--conf spark.driver.memory=2g",
    }
}


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll(read, done, budget_s, what):
    """Read until ``done(value)``; at most 2 s between reads, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _app_state(emrs, app_id):
    try:
        return emrs.get_application(applicationId=app_id)["application"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "TERMINATED"
        raise


def _retire_application(emrs, app_id):
    """Stop the application if it runs, delete it, and wait until it is TERMINATED."""
    state = _poll(lambda: _app_state(emrs, app_id), lambda s: s != "STARTING", budget_s=600, what="settled state")
    if state == "STARTED":
        emrs.stop_application(applicationId=app_id)
    _poll(lambda: _app_state(emrs, app_id), lambda s: s in ("STOPPED", "CREATED", "TERMINATED"), budget_s=600, what="a stopped application")
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _app_state(emrs, app_id), lambda s: s == "TERMINATED", budget_s=300, what="a deleted application")


def _finish_run(emrs, app_id, run_id):
    """Cancel the run unless it already ended, then wait for its terminal state."""
    state = emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]["state"]
    if state not in _TERMINAL_RUN:
        try:
            emrs.cancel_job_run(applicationId=app_id, jobRunId=run_id)
        except ClientError as exc:
            # A run that ended between the read and the cancel is no longer cancellable.
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
    _poll(lambda: emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]["state"],
          lambda s: s in _TERMINAL_RUN, budget_s=900, what="a terminal job run")


def _submit(emrs, **request):
    """StartJobRun, retrying only while the new execution role is not yet assumable."""
    for attempt in range(8):
        try:
            return emrs.start_job_run(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or "Could not assume runtime role" not in err.get("Message", ""):
                raise
        time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartJobRun replayed with its client token returns the original run, but the same token
    with a changed request is refused with ConflictException and starts no second run.

    Reference: https://docs.aws.amazon.com/emr-serverless/latest/APIReference/API_StartJobRun.html
    """
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")

    role_name = ctx.unique_name("sim2real-emrs-jobtok-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "emr-serverless.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-jobtok-"),
        releaseLabel="emr-7.13.0",
        type="SPARK",
        clientToken=ctx.unique_name("app-"),
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda: _retire_application(emrs, app_id))
    _poll(lambda: _app_state(emrs, app_id), lambda s: s == "CREATED", budget_s=300, what="a CREATED application")

    token = ctx.unique_name("run-")
    request = dict(applicationId=app_id, clientToken=token, executionRoleArn=role_arn,
                   jobDriver=_SPARK_PI, name="pi-first")
    first = _submit(emrs, **request)
    run_id = first["jobRunId"]
    ctx.on_cleanup(lambda: _finish_run(emrs, app_id, run_id))

    replay = emrs.start_job_run(**request)
    assert replay["jobRunId"] == run_id, (
        "replaying the identical request under its client token returned a different job run id"
    )

    code, message = _refusal(lambda: emrs.start_job_run(**{**request, "name": "pi-second"}))
    assert code == "ConflictException", (
        f"reusing the client token with a different name gave {code!r}, expected ConflictException"
    )
    assert message == "Request did not match the original", (
        f"conflict message was {message!r}"
    )

    names = sorted(
        r.get("name", "")
        for page in emrs.get_paginator("list_job_runs").paginate(applicationId=app_id)
        for r in page["jobRuns"]
    )
    assert names == ["pi-first"], f"after the refusal the application's job runs are {names!r}"
    stored = emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]
    assert stored["name"] == "pi-first", (
        f"the refused request changed the original run's name to {stored['name']!r}"
    )

    # The changed request is legal under a fresh token.
    other_id = emrs.start_job_run(
        **{**request, "name": "pi-second", "clientToken": ctx.unique_name("run-")}
    )["jobRunId"]
    ctx.on_cleanup(lambda: _finish_run(emrs, app_id, other_id))
    assert other_id != run_id, "a fresh token returned the original run instead of a new one"
    second = emrs.get_job_run(applicationId=app_id, jobRunId=other_id)["jobRun"]
    assert second["name"] == "pi-second", f"the new run is named {second['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
