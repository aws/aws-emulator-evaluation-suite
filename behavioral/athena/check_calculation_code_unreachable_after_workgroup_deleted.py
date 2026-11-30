"""calculation-code-unreachable-after-workgroup-deleted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculation-code-unreachable-after-workgroup-deleted"
GROUP = "spark-calculations"
SERVICES = ["athena"]

_ENGINE = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
_CODE = "print(sum(range(10)))"
_REFUSED = ("InvalidRequestException", "Not authorized to make this request.")
_NO_WORKGROUP = ("InvalidRequestException", "WorkGroup is not found.")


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


def _refusal(fn):
    """``fn()``'s (code, message), or ``("accepted", ...)`` naming what came back instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    return "accepted", json.dumps(answer, default=str)[:200]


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
    name = ctx.unique_name("sim2real-behav-wgdel-role-")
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
    bucket = ctx.unique_name("sim2real-behav-wgdel-")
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


def _workgroup(ctx, athena, role_arn: str, bucket: str) -> str:
    name = ctx.unique_name("sim2real-behav-wgdel-wg-")
    athena.create_work_group(
        Name=name,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calculations/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        try:
            athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != _NO_WORKGROUP:
                raise

    ctx.on_cleanup(drop)
    # Athena writes each Spark session's logs to a group named after the workgroup.
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws-athena/{name}"))
    return name


def _session_state(athena, session_id: str) -> str:
    return athena.get_session_status(SessionId=session_id)["Status"]["State"]


def _open_session(ctx, athena, workgroup: str, closed: dict) -> str:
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
        if closed.get(session_id):
            return
        if _session_state(athena, session_id) in ("TERMINATED", "FAILED"):
            return
        athena.terminate_session(SessionId=session_id)
        _wait_for(ctx, lambda: _session_state(athena, session_id),
                  lambda s: s in ("TERMINATED", "FAILED"), 180.0, "session teardown")

    ctx.on_cleanup(close)
    state = _wait_for(ctx, lambda: _session_state(athena, session_id),
                      lambda s: s in ("IDLE", "FAILED", "TERMINATED", "DEGRADED"), 300.0,
                      "session start")
    assert state == "IDLE", f"the session settled in {state!r}, not IDLE"
    return session_id


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A calculation's code stays readable after its session terminates, but once the workgroup is
    deleted GetCalculationExecutionCode, ListCalculationExecutions and StartCalculationExecution on
    that session are all refused as unauthorized.
    """
    athena = ctx.client("athena")
    bucket = _results_bucket(ctx, ctx.client("s3"))
    role_arn = _spark_role(ctx, ctx.client("iam"), bucket)
    workgroup = _workgroup(ctx, athena, role_arn, bucket)
    closed: dict = {}
    session_id = _open_session(ctx, athena, workgroup, closed)

    calc_id = athena.start_calculation_execution(SessionId=session_id, CodeBlock=_CODE)["CalculationExecutionId"]
    state = _wait_for(
        ctx,
        lambda: athena.get_calculation_execution_status(CalculationExecutionId=calc_id)["Status"]["State"],
        lambda s: s in ("COMPLETED", "FAILED", "CANCELED"), 180.0, "calculation")
    assert state == "COMPLETED", f"the calculation ended {state!r}, not COMPLETED"

    athena.terminate_session(SessionId=session_id)
    ended = _wait_for(ctx, lambda: _session_state(athena, session_id),
                      lambda s: s in ("TERMINATED", "FAILED"), 180.0, "session termination")
    assert ended == "TERMINATED", f"the terminated session settled in {ended!r}"
    closed[session_id] = True

    kept = athena.get_calculation_execution_code(CalculationExecutionId=calc_id)["CodeBlock"]
    assert kept == _CODE, f"after session termination the stored code read back as {kept!r}"
    listed = [c["CalculationExecutionId"]
              for c in athena.list_calculation_executions(SessionId=session_id)["Calculations"]]
    assert listed == [calc_id], f"the terminated session listed {len(listed)} calculation(s), expected 1"

    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    gone = _wait_for(ctx, lambda: _refusal(lambda: athena.get_work_group(WorkGroup=workgroup)),
                     lambda r: r[0] != "accepted", 60.0, "workgroup deletion")
    assert gone == _NO_WORKGROUP, f"GetWorkGroup after deletion answered {gone!r}"

    code_read = _wait_for(
        ctx, lambda: _refusal(lambda: athena.get_calculation_execution_code(CalculationExecutionId=calc_id)),
        lambda r: r[0] != "accepted", 60.0, "code read after workgroup deletion")
    assert code_read == _REFUSED, f"GetCalculationExecutionCode after deletion answered {code_read!r}"
    listing = _refusal(lambda: athena.list_calculation_executions(SessionId=session_id))
    assert listing == _REFUSED, f"ListCalculationExecutions after deletion answered {listing!r}"
    start = _refusal(lambda: athena.start_calculation_execution(SessionId=session_id, CodeBlock=_CODE))
    assert start == _REFUSED, f"StartCalculationExecution after deletion answered {start!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
