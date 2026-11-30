"""raising-calculation-reports-failed-and-session-stays-usable."""
from __future__ import annotations

import json
import time
import uuid
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "raising-calculation-reports-failed-and-session-stays-usable"
GROUP = "spark-calculations"
SERVICES = ["athena"]

_CALC_DONE = {"COMPLETED", "FAILED", "CANCELED"}
_ENGINE = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}


def _wait_s(ctx, cap_s):
    """cap_s, or less when the check has less time left, keeping 5 s for the failure message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _until(read, accept, what, ctx, cap_s, *, teardown=False):
    """Re-read until accept(value) holds and return the value; raise naming the last one.

    A teardown wait keeps its own cap, since the check's time has already run out by then.
    """
    stop_at = time.monotonic() + (cap_s if teardown else _wait_s(ctx, cap_s))
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() >= stop_at:
            raise AssertionError(f"{what}: still {value!r} after {cap_s}s")
        time.sleep(2.0)


def _results_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ath-fail-")
    extra = {}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)

    def drop():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"could not delete result objects: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(drop)
    return bucket


def _execution_role(ctx, bucket, workgroup):
    """A role Athena assumes for the session, limited to this bucket and this workgroup."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ath-fail-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "athena.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                           "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["athena:GetWorkGroup", "athena:GetSession", "athena:GetSessionStatus",
                           "athena:TerminateSession", "athena:StartCalculationExecution",
                           "athena:GetCalculationExecution",
                           "athena:GetCalculationExecutionStatus",
                           "athena:StopCalculationExecution"],
                "Resource": f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="session-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="session-access"))
    return arn


def _idle_session(ctx, athena, workgroup):
    """Start a session, retrying only while the new role is not yet assumable, and wait for IDLE."""
    session_id = None
    for attempt in range(8):
        try:
            session_id = athena.start_session(
                WorkGroup=workgroup, EngineConfiguration=_ENGINE, Description="sim2real failure",
                ClientRequestToken=uuid.uuid4().hex,
            )["SessionId"]
            break
        except ClientError as exc:
            # A just-created role reaches Athena with a delay that no API reports.
            if not exc.response["Error"]["Message"].startswith("Misconfigured service role") or attempt == 7:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))

    def stop_session(sid=session_id):
        athena.terminate_session(SessionId=sid)
        _until(lambda: athena.get_session_status(SessionId=sid)["Status"]["State"],
               lambda s: s in ("TERMINATED", "FAILED"), "session teardown", ctx, 120.0,
               teardown=True)

    ctx.on_cleanup(stop_session)
    state = _until(lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
                   lambda s: s in ("IDLE", "FAILED", "DEGRADED", "TERMINATED"),
                   "session start", ctx, 240.0)
    assert state == "IDLE", f"session ended {state!r} instead of becoming IDLE"
    return session_id


def _s3_text(s3, uri):
    parsed = urlparse(uri)
    assert parsed.scheme == "s3", f"result location is not an s3 URI: {uri!r}"
    return s3.get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))["Body"].read().decode()


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A calculation whose code raises ends FAILED in both status reads, its stderr names the
    exception, and the session returns to IDLE and completes the next calculation.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    bucket = _results_bucket(ctx)
    workgroup = ctx.unique_name("sim2real-ath-fail-")
    role_arn = _execution_role(ctx, bucket, workgroup)
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real calculation failure",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calculations/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))
    session_id = _idle_session(ctx, athena, workgroup)

    marker = f"deliberate-{uuid.uuid4().hex[:12]}"
    failing_id = athena.start_calculation_execution(
        SessionId=session_id, CodeBlock=f'raise ValueError("{marker}")\n'
    )["CalculationExecutionId"]
    status = _until(
        lambda: athena.get_calculation_execution_status(CalculationExecutionId=failing_id)["Status"],
        lambda s: s["State"] in _CALC_DONE, "raising calculation", ctx, 120.0,
    )
    assert status["State"] == "FAILED", f"raising calculation ended {status['State']!r}, expected FAILED"
    assert "CompletionDateTime" in status, f"FAILED status carries no CompletionDateTime: {status!r}"

    detail = athena.get_calculation_execution(CalculationExecutionId=failing_id)
    assert detail["Status"]["State"] == "FAILED", (
        f"GetCalculationExecution reports {detail['Status']['State']!r}, expected FAILED"
    )
    assert detail["SessionId"] == session_id, "the failed calculation names another session"
    stderr = _s3_text(s3, detail["Result"]["StdErrorS3Uri"])
    assert f"ValueError: {marker}" in stderr, (
        f"stderr does not carry the raised exception; its tail is {stderr[-300:]!r}"
    )

    _until(lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
           lambda s: s == "IDLE", "session after the failure", ctx, 60.0)
    next_id = athena.start_calculation_execution(
        SessionId=session_id, CodeBlock="print(6 * 7)\n"
    )["CalculationExecutionId"]
    after = _until(
        lambda: athena.get_calculation_execution_status(CalculationExecutionId=next_id)["Status"],
        lambda s: s["State"] in _CALC_DONE, "calculation after the failure", ctx, 120.0,
    )
    assert after["State"] == "COMPLETED", f"next calculation ended {after['State']!r}, expected COMPLETED"
    result = athena.get_calculation_execution(CalculationExecutionId=next_id)["Result"]
    stdout = _s3_text(s3, result["StdOutS3Uri"])
    assert stdout.strip() == "42", f"next calculation printed {stdout!r}, expected 42"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
