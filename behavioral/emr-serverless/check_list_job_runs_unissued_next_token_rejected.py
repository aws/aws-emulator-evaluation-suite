"""list-job-runs-unissued-next-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-runs-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["emr-serverless"]

# Well-formed for the nextToken pattern, but never handed out by any listing.
_UNISSUED_TOKEN = "Zm9yZ2VkLXBhZ2UtdG9rZW4="
_SCRIPT = "from pyspark.sql import SparkSession\nSparkSession.builder.getOrCreate().stop()\n"
_TERMINAL_RUN = {"SUCCESS", "FAILED", "CANCELLED"}
# Documented patterns: ApplicationId and JobRunId, and NextToken.
_ID_RE = re.compile(r"[0-9a-z]{1,64}")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_=-]{1,1024}")
# Application start, run cancellation and application stop each take minutes.
_WAIT_BUDGET_S = 900.0


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-emrs-tok-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key="noop.py", Body=_SCRIPT.encode())
    return name


def _role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-emrs-tok-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "emr-serverless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    read_script = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-script", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-script"), "NoSuchEntity"
    ))
    return arn


def _submit(emrs, app_id: str, role_arn: str, bucket: str, token: str) -> str:
    """StartJobRun, retried while the new execution role is not yet assumable."""
    for attempt in range(8):
        try:
            run_id = emrs.start_job_run(
                applicationId=app_id,
                clientToken=token,
                executionRoleArn=role_arn,
                jobDriver={"sparkSubmit": {
                    "entryPoint": f"s3://{bucket}/noop.py",
                    "sparkSubmitParameters": (
                        "--conf spark.driver.cores=1 --conf spark.driver.memory=2g "
                        "--conf spark.executor.cores=1 --conf spark.executor.memory=2g "
                        "--conf spark.executor.instances=1 --conf spark.dynamicAllocation.enabled=false"
                    ),
                }},
                tags={"sim2real": CHECK},
            )["jobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        assert isinstance(run_id, str) and _ID_RE.fullmatch(run_id), (
            f"StartJobRun answered a jobRunId of {len(str(run_id))} chars, not [0-9a-z]{{1,64}}"
        )
        return run_id
    raise AssertionError("unreachable")


def _all_ids(emrs, app_id: str) -> list[str]:
    ids: list[str] = []
    for page in emrs.get_paginator("list_job_runs").paginate(applicationId=app_id):
        ids.extend(run["id"] for run in page["jobRuns"])
    return ids


def _finish(emrs, ctx, app_id: str, run_ids: list[str]) -> None:
    """Wait for every run, stop the application and delete it, waiting until it is TERMINATED."""
    if emrs.get_application(applicationId=app_id)["application"]["state"] == "TERMINATED":
        return
    for run_id in run_ids:
        _poll(
            lambda r=run_id: emrs.get_job_run(applicationId=app_id, jobRunId=r)["jobRun"]["state"],
            lambda s: s in _TERMINAL_RUN, "job run terminal state", min(_WAIT_BUDGET_S, ctx.time_left()),
        )
    state = emrs.get_application(applicationId=app_id)["application"]["state"]
    if state in ("STARTING", "STARTED"):
        emrs.stop_application(applicationId=app_id)
    _poll(
        lambda: emrs.get_application(applicationId=app_id)["application"]["state"],
        lambda s: s in ("CREATED", "STOPPED"), "application deletable",
        min(_WAIT_BUDGET_S, ctx.time_left()),
    )
    emrs.delete_application(applicationId=app_id)

    def terminated() -> bool:
        try:
            return emrs.get_application(applicationId=app_id)["application"]["state"] == "TERMINATED"
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise

    _poll(terminated, bool, "application TERMINATED", min(_WAIT_BUDGET_S, ctx.time_left()))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListJobRuns refuses a well-formed nextToken it never issued with ValidationException,
    while the token a real first page issued still resumes the listing at its second run.
    """
    emrs = ctx.client("emr-serverless")
    bucket = _bucket(ctx)
    role_arn = _role(ctx, bucket)

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-tok-"),
        releaseLabel="emr-7.9.0",
        type="SPARK",
        clientToken=ctx.unique_name("tok"),
        autoStartConfiguration={"enabled": True},
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 1},
        maximumCapacity={"cpu": "4 vCPU", "memory": "16 GB"},
        tags={"sim2real": CHECK},
    )["applicationId"]
    run_ids: list[str] = []
    ctx.on_cleanup(_teardown(lambda: _finish(emrs, ctx, app_id, list(run_ids)), "ResourceNotFoundException"))
    assert isinstance(app_id, str) and _ID_RE.fullmatch(app_id), (
        f"CreateApplication answered an applicationId of {len(str(app_id))} chars, not [0-9a-z]{{1,64}}"
    )
    _poll(
        lambda: emrs.get_application(applicationId=app_id)["application"]["state"],
        lambda s: s == "CREATED", "application CREATED", min(_WAIT_BUDGET_S, ctx.time_left()),
    )

    for label in ("first", "second"):
        run_ids.append(_submit(emrs, app_id, role_arn, bucket, ctx.unique_name(label)))
    for run_id in run_ids:
        emrs.cancel_job_run(applicationId=app_id, jobRunId=run_id)

    listed = _poll(
        lambda: _all_ids(emrs, app_id),
        lambda ids: sorted(ids) == sorted(run_ids), "both job runs listed", min(_WAIT_BUDGET_S, ctx.time_left()),
    )
    assert sorted(listed) == sorted(run_ids), f"listing held {listed!r}, expected {run_ids!r}"

    first = emrs.list_job_runs(applicationId=app_id, maxResults=1)
    assert len(first["jobRuns"]) == 1, f"maxResults=1 returned {len(first['jobRuns'])} runs"
    issued = first.get("nextToken")
    assert isinstance(issued, str) and _TOKEN_RE.fullmatch(issued), (
        f"a first page of one of two runs carried nextToken {type(issued).__name__} "
        f"of length {len(issued or '')}, not [A-Za-z0-9_=-]{{1,1024}}"
    )
    assert issued != _UNISSUED_TOKEN, "the first page issued the very token treated as unissued"

    got = _refusal(lambda: emrs.list_job_runs(applicationId=app_id, maxResults=1, nextToken=_UNISSUED_TOKEN))
    assert got == ("ValidationException", "Invalid token encountered"), f"an unissued nextToken was answered {got!r}"

    second = emrs.list_job_runs(applicationId=app_id, maxResults=1, nextToken=issued)
    page_ids = [r["id"] for r in first["jobRuns"]] + [r["id"] for r in second["jobRuns"]]
    assert sorted(page_ids) == sorted(run_ids), (
        f"the issued token's two pages held {page_ids!r}, expected each of {run_ids!r} once"
    )

    _finish(emrs, ctx, app_id, run_ids)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
