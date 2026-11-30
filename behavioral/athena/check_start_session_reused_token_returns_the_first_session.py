"""start-session-reused-token-returns-the-first-session."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-reused-token-returns-the-first-session"
GROUP = "spark-sessions"
SERVICES = ["athena"]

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
    bucket = ctx.unique_name("sim2real-ath-tok-")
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
    name = ctx.unique_name("sim2real-ath-tok-")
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


def _start(ctx, athena, **kwargs):
    """StartSession, retrying only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return athena.start_session(EngineConfiguration=_ENGINE, **kwargs)
        except ClientError as exc:
            # A just-created role reaches Athena with a delay that no API reports.
            if not exc.response["Error"]["Message"].startswith("Misconfigured service role") or attempt == 7:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    raise AssertionError("unreachable: the last attempt re-raises")


def _end_session(ctx, athena, session_id):
    athena.terminate_session(SessionId=session_id)
    _until(lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
           lambda s: s in ("TERMINATED", "FAILED"), "session teardown", ctx, 120.0, teardown=True)


def _listed(athena, workgroup):
    ids = []
    token = None
    while True:
        page = athena.list_sessions(WorkGroup=workgroup, **({"NextToken": token} if token else {}))
        ids.extend(s["SessionId"] for s in page.get("Sessions", []))
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartSession repeated with the same ClientRequestToken returns the first session and creates
    no other, even with a changed Description, while a fresh token starts a second session.
    """
    athena = ctx.client("athena")
    bucket = _results_bucket(ctx)
    workgroup = ctx.unique_name("sim2real-ath-tok-")
    role_arn = _execution_role(ctx, bucket, workgroup)
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real session token",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calculations/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    token = uuid.uuid4().hex
    first = _start(ctx, athena, WorkGroup=workgroup, Description="first request", ClientRequestToken=token)
    first_id = first["SessionId"]
    ctx.on_cleanup(lambda: _end_session(ctx, athena, first_id))

    repeat = athena.start_session(WorkGroup=workgroup, EngineConfiguration=_ENGINE,
                                  Description="first request", ClientRequestToken=token)
    if repeat["SessionId"] != first_id:
        ctx.on_cleanup(lambda sid=repeat["SessionId"]: _end_session(ctx, athena, sid))
    changed = athena.start_session(WorkGroup=workgroup, EngineConfiguration=_ENGINE,
                                   Description="changed request", ClientRequestToken=token)
    if changed["SessionId"] != first_id:
        ctx.on_cleanup(lambda sid=changed["SessionId"]: _end_session(ctx, athena, sid))
    assert repeat["SessionId"] == first_id, "an identical repeat with the same token started another session"
    assert changed["SessionId"] == first_id, "a changed repeat with the same token started another session"

    fresh = athena.start_session(WorkGroup=workgroup, EngineConfiguration=_ENGINE,
                                 Description="first request", ClientRequestToken=uuid.uuid4().hex)
    fresh_id = fresh["SessionId"]
    ctx.on_cleanup(lambda: _end_session(ctx, athena, fresh_id))
    assert fresh_id != first_id, "a fresh token returned the existing session instead of a new one"

    described = athena.get_session(SessionId=first_id)
    assert described["Description"] == "first request", (
        f"the session's Description became {described['Description']!r} after the changed repeat"
    )
    assert described["WorkGroup"] == workgroup, f"the session belongs to {described['WorkGroup']!r}"
    listed = _until(lambda: _listed(athena, workgroup), lambda ids: len(ids) >= 2,
                    "sessions listed in the workgroup", ctx, 60.0)
    assert listed == sorted([first_id, fresh_id]), (
        f"the workgroup lists {len(listed)} session(s); expected exactly the first and the fresh one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
