"""start-job-run-on-unstarted-application-without-auto-start-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-job-run-on-unstarted-application-without-auto-start-rejected"
GROUP = "job-run-validation"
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
    state = _poll(lambda: _app_state(emrs, app_id), lambda s: s != "STARTING",
                  budget_s=600, what="a settled application")
    if state == "STARTED":
        emrs.stop_application(applicationId=app_id)
    _poll(lambda: _app_state(emrs, app_id), lambda s: s in ("STOPPED", "CREATED", "TERMINATED"),
          budget_s=600, what="a stopped application")
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _app_state(emrs, app_id), lambda s: s == "TERMINATED",
          budget_s=300, what="a deleted application")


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


def _run_names(emrs, app_id):
    return sorted(
        r.get("name", "")
        for page in emrs.get_paginator("list_job_runs").paginate(applicationId=app_id)
        for r in page["jobRuns"]
    )


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartJobRun on a CREATED application whose auto-start is disabled is refused with
    ValidationException and queues nothing; once the application is STARTED the same request runs.

    Reference: https://docs.aws.amazon.com/emr-serverless/latest/APIReference/API_AutoStartConfig.html
    """
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")

    role_name = ctx.unique_name("sim2real-emrs-noauto-")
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
        name=ctx.unique_name("sim2real-emrs-noauto-"),
        releaseLabel="emr-7.13.0",
        type="SPARK",
        clientToken=ctx.unique_name("app-"),
        autoStartConfiguration={"enabled": False},
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda: _retire_application(emrs, app_id))
    _poll(lambda: _app_state(emrs, app_id), lambda s: s == "CREATED",
          budget_s=300, what="a CREATED application")
    described = emrs.get_application(applicationId=app_id)["application"]
    assert described["autoStartConfiguration"] == {"enabled": False}, (
        f"auto-start reads back as {described['autoStartConfiguration']!r}"
    )

    request = dict(applicationId=app_id, clientToken=ctx.unique_name("run-"),
                   executionRoleArn=role_arn, jobDriver=_SPARK_PI, name="pi-gated")
    code, message = _refusal(lambda: emrs.start_job_run(**request))
    assert code == "ValidationException", (
        f"StartJobRun on an unstarted application without auto-start gave {code!r}"
    )
    assert message == (
        "Job run cannot be started as Application is not in STARTED state and auto-start is disabled"
    ), f"refusal message was {message!r}"
    assert _run_names(emrs, app_id) == [], "the refused request left a job run on the application"
    state = _app_state(emrs, app_id)
    assert state == "CREATED", f"the refused request moved the application to {state!r}"

    emrs.start_application(applicationId=app_id)
    _poll(lambda: _app_state(emrs, app_id), lambda s: s == "STARTED",
          budget_s=600, what="a STARTED application")

    run_id = _submit(emrs, **request)["jobRunId"]
    ctx.on_cleanup(lambda: _finish_run(emrs, app_id, run_id))
    assert _run_names(emrs, app_id) == ["pi-gated"], (
        f"after the start the application's job runs are {_run_names(emrs, app_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
