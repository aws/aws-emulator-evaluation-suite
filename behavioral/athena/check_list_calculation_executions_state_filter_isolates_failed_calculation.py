"""list-calculation-executions-state-filter-isolates-failed-calculation."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-calculation-executions-state-filter-isolates-failed-calculation"
GROUP = "spark-calculations"
SERVICES = ["athena"]

_ENGINE = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
_CALC_DONE = {"COMPLETED", "FAILED", "CANCELED"}
_MARKER = "calculation-raised-on-purpose"


def _remaining(ctx, cap_s: float) -> float:
    """Seconds a wait may use: ``cap_s``, held under what is left of the check's own time."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _wait_for(ctx, read, accept, cap_s: float, what: str):
    """Read until ``accept(value)``; raise naming the last value when the time runs out."""
    deadline = time.monotonic() + _remaining(ctx, cap_s)
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2.0)


def _swallow(undo, *codes: str):
    """A teardown that treats only the named not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete the session log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"session log group kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _spark_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-behav-calcfail-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*",
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["logs:*", "glue:*", "athena:*"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="spark-session", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_swallow(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="spark-session"), "NoSuchEntity"))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


def _results_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-behav-calcfail-")
    kwargs = {}
    # us-east-1 is the one Region where S3 refuses a LocationConstraint naming itself
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)

    def drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_swallow(drop, "NoSuchBucket"))
    return bucket


def _open_session(ctx, athena, workgroup: str) -> str:
    """Start a session, retrying only while the new role is not yet assumable by Athena."""
    for attempt in range(8):
        try:
            session_id = athena.start_session(WorkGroup=workgroup, EngineConfiguration=_ENGINE)["SessionId"]
            break
        except ClientError as exc:
            if not exc.response["Error"].get("Message", "").startswith("Misconfigured service role"):
                raise
            if attempt == 7:
                raise AssertionError(f"the execution role never became usable: {exc}") from exc
            time.sleep(min(2.0 * 2 ** attempt, 20.0))  # IAM propagation exposes nothing to poll

    def close() -> None:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in ("TERMINATED", "FAILED"):
            return
        athena.terminate_session(SessionId=session_id)
        _wait_for(ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
                  lambda s: s in ("TERMINATED", "FAILED"), 180.0, "session teardown")

    ctx.on_cleanup(close)
    state = _wait_for(ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
                      lambda s: s in ("IDLE", "FAILED", "TERMINATED", "DEGRADED"), 300.0,
                      "session start")
    assert state == "IDLE", f"the session settled in {state!r}, not IDLE"
    return session_id


def _run_calc(ctx, athena, session_id: str, code: str) -> tuple[str, str]:
    calc_id = athena.start_calculation_execution(SessionId=session_id, CodeBlock=code)["CalculationExecutionId"]
    state = _wait_for(
        ctx,
        lambda: athena.get_calculation_execution_status(CalculationExecutionId=calc_id)["Status"]["State"],
        lambda s: s in _CALC_DONE, 180.0, "calculation")
    return calc_id, state


def _listed(athena, session_id: str, **kwargs) -> dict[str, str]:
    found: dict[str, str] = {}
    token = None
    for _ in range(20):
        page = athena.list_calculation_executions(
            SessionId=session_id, **kwargs, **({"NextToken": token} if token else {}))
        for calc in page["Calculations"]:
            found[calc["CalculationExecutionId"]] = calc["Status"]["State"]
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListCalculationExecutions kept returning a NextToken after 20 pages")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A calculation whose code raises ends FAILED; ListCalculationExecutions reports it FAILED and a
    StateFilter of FAILED or COMPLETED returns only the matching calculation of the session.
    """
    athena = ctx.client("athena")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = _results_bucket(ctx, s3)
    role_arn = _spark_role(ctx, iam, bucket)
    workgroup = ctx.unique_name("sim2real-behav-calcfail-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calculations/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))
    # Athena writes each Spark session's logs to a group named after the workgroup.
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws-athena/{workgroup}"))

    session_id = _open_session(ctx, athena, workgroup)

    good_id, good_state = _run_calc(ctx, athena, session_id, "print(17 * 3)")
    assert good_state == "COMPLETED", f"the arithmetic calculation ended {good_state!r}, not COMPLETED"
    bad_id, bad_state = _run_calc(ctx, athena, session_id, f"raise ValueError({_MARKER!r})")
    assert bad_state == "FAILED", f"the raising calculation ended {bad_state!r}, not FAILED"

    every = _listed(athena, session_id)
    assert every == {good_id: "COMPLETED", bad_id: "FAILED"}, (
        f"unfiltered listing reported {sorted(every.values())!r} for {len(every)} calculation(s), "
        "expected one COMPLETED and one FAILED"
    )
    failed_only = _listed(athena, session_id, StateFilter="FAILED")
    assert failed_only == {bad_id: "FAILED"}, (
        f"StateFilter=FAILED returned {len(failed_only)} calculation(s) in states "
        f"{sorted(failed_only.values())!r}, expected only the raising one"
    )
    completed_only = _listed(athena, session_id, StateFilter="COMPLETED")
    assert completed_only == {good_id: "COMPLETED"}, (
        f"StateFilter=COMPLETED returned {len(completed_only)} calculation(s) in states "
        f"{sorted(completed_only.values())!r}, expected only the arithmetic one"
    )

    result = athena.get_calculation_execution(CalculationExecutionId=bad_id)["Result"]
    stderr_uri = urlparse(result["StdErrorS3Uri"])
    assert stderr_uri.scheme == "s3" and stderr_uri.netloc == bucket, (
        f"the failed calculation's stderr was not written to the workgroup bucket: {stderr_uri.scheme!r}"
    )
    stderr = s3.get_object(Bucket=bucket, Key=stderr_uri.path.lstrip("/"))["Body"].read().decode()
    assert f"ValueError: {_MARKER}" in stderr, (
        f"the failed calculation's stderr does not carry the raised error: {stderr[-400:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
