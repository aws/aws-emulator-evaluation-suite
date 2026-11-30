"""start-session-with-tags-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-with-tags-rejected"
GROUP = "spark-calculations"
SERVICES = ["athena"]

def _left(ctx, cap_s):
    """Seconds a wait may take: cap_s, cut to what the check has left less a margin."""
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(1.0, min(cap_s, remaining - 10.0))


def _gone(undo, *missing):
    """Cleanup that runs undo() and accepts only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _clear_bucket(s3, bucket):
    """Delete every object Athena wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) not deleted from the results bucket")
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role, policy):
    iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _end_session(athena, session_id, budget_s):
    """Terminate the session and wait until Athena reports it TERMINATED."""
    athena.terminate_session(SessionId=session_id)
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in {"TERMINATED", "FAILED"}:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"session still {state} after termination was requested")
        time.sleep(2)


def _workgroup_sessions(athena, workgroup):
    """Session id to state for every session ListSessions returns in the workgroup, all pages."""
    sessions, token = {}, None
    for _ in range(20):
        page = athena.list_sessions(WorkGroup=workgroup, **({"NextToken": token} if token else {}))
        sessions.update({s["SessionId"]: s["Status"]["State"] for s in page["Sessions"]})
        token = page.get("NextToken")
        if not token:
            return sessions
    raise AssertionError("ListSessions kept returning a NextToken after 20 pages")


def _spark_session(ctx, athena, iam):
    """A results bucket, an execution role scoped to it, a Spark workgroup and an IDLE session."""
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bucket = ctx.unique_name("sim2real-spktags-")
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    workgroup = ctx.unique_name("sim2real-spktags-wg-")
    wg_arn = f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"
    role = ctx.unique_name("sim2real-spktags-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    policy = "spark-results"
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": [
            "athena:GetWorkGroup", "athena:GetSessionStatus", "athena:TerminateSession",
            "athena:GetCalculationExecution", "athena:GetCalculationExecutionStatus",
            "athena:ListCalculationExecutions"], "Resource": wg_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(grants))

    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calc/"},
        },
        Tags=tag,
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    engine = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
    ended = []
    # A session that cannot yet assume the new role ends before IDLE; IAM exposes no condition
    # to wait on, so the session start is retried a bounded number of times.
    time.sleep(10)  # fixed-wait: IAM propagation of the new execution role
    for attempt in range(4):
        session_id = athena.start_session(
            WorkGroup=workgroup, EngineConfiguration=engine, SessionIdleTimeoutInMinutes=15,
        )["SessionId"]
        ctx.on_cleanup(_gone(lambda sid=session_id: _end_session(athena, sid, 60), "ResourceNotFoundException"))
        deadline = time.monotonic() + _left(ctx, 180)
        while True:
            status = athena.get_session_status(SessionId=session_id)["Status"]
            if status["State"] == "IDLE":
                return bucket, session_id
            if status["State"] in {"FAILED", "TERMINATED", "DEGRADED"}:
                ended.append((status["State"], status.get("StateChangeReason")))
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"Spark session still {status['State']!r}, never IDLE")
            time.sleep(2)
        time.sleep(5 * (attempt + 1))
    raise AssertionError(f"no Spark session reached IDLE; each start ended as {ended!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSession refuses Tags on a Spark session with InvalidRequestException and starts nothing,
    while the same request without Tags starts a session that reaches IDLE in that workgroup.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_StartSession.html
    """
    athena = ctx.client("athena")
    iam = ctx.client("iam")
    _bucket, control = _spark_session(ctx, athena, iam)
    workgroup = athena.get_session(SessionId=control)["WorkGroup"]

    before = _workgroup_sessions(athena, workgroup)
    assert control in before, "the control session is not listed in its workgroup"

    engine = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
    try:
        accepted = athena.start_session(
            WorkGroup=workgroup, EngineConfiguration=engine, SessionIdleTimeoutInMinutes=15,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(lambda sid=accepted["SessionId"]: _end_session(athena, sid, 60))
        raise AssertionError(f"StartSession accepted Tags on a Spark session: state {accepted.get('State')!r}")
    assert got == ("InvalidRequestException", "tags are not allowed for Athena Spark session "), (
        f"StartSession with Tags answered {got!r}")

    after = _workgroup_sessions(athena, workgroup)
    assert set(after) == set(before), (
        f"the workgroup lists {len(after)} session(s) after the refusal, {len(before)} before it; "
        f"{len(set(after) - set(before))} appeared")
    assert after[control] == "IDLE", f"the control session is listed {after[control]!r}, expected IDLE"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
