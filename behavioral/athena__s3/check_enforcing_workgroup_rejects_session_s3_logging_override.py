"""enforcing-workgroup-rejects-session-s3-logging-override."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enforcing-workgroup-rejects-session-s3-logging-override"
GROUP = "spark-logging"
SERVICES = ["athena", "s3"]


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _empty_and_delete(s3, bucket: str) -> None:
    """Empty and delete the bucket, emptying again when a late log object lands meanwhile."""
    for attempt in range(6):
        for key in _keys(s3, bucket, ""):
            s3.delete_object(Bucket=bucket, Key=key)
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _sessions(athena, workgroup: str) -> list[str]:
    found, token = [], None
    while True:
        page = athena.list_sessions(WorkGroup=workgroup, **({"NextToken": token} if token else {}))
        found += [s["SessionId"] for s in page.get("Sessions", [])]
        token = page.get("NextToken")
        if not token:
            return found


def _session_state(athena, session_id: str, wanted: set[str], budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in wanted or state in ("TERMINATED", "FAILED"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"session still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _end_session(athena, session_id: str) -> None:
    """Terminate the session unless it has already ended, then wait for it to be TERMINATED."""
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATING", "TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    _session_state(athena, session_id, {"TERMINATED"}, 300.0)


def _once_role_assumable(start):
    """Run ``start()``, retrying while Athena cannot yet assume the just-created execution role."""
    for attempt in range(8):
        try:
            return start()
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidRequestException"
                           and err.get("Message", "").startswith("Misconfigured service role"))
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Spark workgroup that enforces its configuration refuses a session's own S3 logging
    location; once enforcement is off, the identical StartSession runs and logs to that location.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-logging-monitoring.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-enforce-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-xsvc-enforce-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "athena.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="log-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*",
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="log-bucket"),
                             "NoSuchEntity"))

    workgroup = ctx.unique_name("sim2real-xsvc-enforce-")
    for attempt in range(8):
        try:
            athena.create_work_group(
                Name=workgroup,
                Configuration={"EngineVersion": {"SelectedEngineVersion": "Apache Spark version 3.5"},
                               "ExecutionRole": role_arn,
                               "EnforceWorkGroupConfiguration": True},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable; Athena checks that at creation.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True))

    log_prefix = "session-logs/"

    def start():
        return athena.start_session(
            WorkGroup=workgroup,
            EngineConfiguration={},
            MonitoringConfiguration={
                "S3LoggingConfiguration": {"Enabled": True,
                                           "LogLocation": f"s3://{bucket}/{log_prefix}"},
            },
            SessionIdleTimeoutInMinutes=5,
        )

    got = _refusal(start)
    want = ("InvalidRequestException",
            "MonitoringConfiguration cannot be specified when workgroup enforces its configuration")
    assert got == want, f"session logging under enforcement: expected {want!r}, got {got!r}"
    assert _sessions(athena, workgroup) == [], (
        f"the refused request left sessions {_sessions(athena, workgroup)!r}"
    )

    athena.update_work_group(WorkGroup=workgroup,
                             ConfigurationUpdates={"EnforceWorkGroupConfiguration": False})
    enforced = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"]
    assert enforced["EnforceWorkGroupConfiguration"] is False, f"workgroup now {enforced!r}"

    session_id = _once_role_assumable(start)["SessionId"]
    ctx.on_cleanup(lambda s=session_id: _end_session(athena, s))
    assert _sessions(athena, workgroup) == [session_id], (
        f"the workgroup lists {_sessions(athena, workgroup)!r}, expected only the new session"
    )
    left = ctx.time_left()
    left = 900.0 if left is None else left
    state = _session_state(athena, session_id, {"IDLE"}, min(600.0, left - 400))
    assert state == "IDLE", f"the restored request's session reached {state!r} instead of IDLE"
    _end_session(athena, session_id)

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(300.0, left - 120)
    while True:
        if _keys(s3, bucket, log_prefix):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no log object reached s3://{bucket}/{log_prefix}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
