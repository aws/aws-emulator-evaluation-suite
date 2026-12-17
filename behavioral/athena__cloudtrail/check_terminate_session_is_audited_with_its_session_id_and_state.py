"""terminate-session-is-audited-with-its-session-id-and-state."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-session-is-audited-with-its-session-id-and-state"
GROUP = "audit"
SERVICES = ["athena", "cloudtrail"]

_ENGINE = "PySpark engine version 3"
# Event history indexes a management event a few minutes after the call; this bounds the poll.
_TRAIL_BUDGET_S = 600.0
# A Spark session takes about a minute to reach IDLE, and a terminated one a little to end.
_SESSION_BUDGET_S = 420.0
_PAGES = 30
_ROLE_ATTEMPTS = 8


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _session_state(ctx, athena, session_id, done):
    """Poll GetSessionStatus until its state is in done, then return it."""
    deadline = time.monotonic() + _cap(ctx, _SESSION_BUDGET_S)
    while True:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in done:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"session still {state!r} at its deadline; waited for {done!r}")
        time.sleep(2.0)


def _end_session(ctx, athena, session_id):
    """Terminate the session unless it already ended, and wait until it has."""
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATED", "FAILED", "DEGRADED"):
        athena.terminate_session(SessionId=session_id)
    _session_state(ctx, athena, session_id, ("TERMINATED", "FAILED"))


def _start_session(athena, workgroup, role_arn):
    """StartSession, retried while the new execution role is not yet assumable by Athena."""
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            return athena.start_session(
                WorkGroup=workgroup,
                Description="sim2real session",
                EngineConfiguration={
                    "CoordinatorDpuSize": 1,
                    "MaxConcurrentDpus": 2,
                    "DefaultExecutorDpuSize": 1,
                },
                SessionIdleTimeoutInMinutes=5,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            if attempt == _ROLE_ATTEMPTS - 1:
                raise AssertionError(
                    f"StartSession kept refusing the new execution role: {exc.response['Error']!r}"
                ) from exc
            time.sleep(min(2.0 * 2**attempt, 20.0))
    raise AssertionError("unreachable")


def _trail_record(ctx, ct, since, request_id):
    """The TerminateSession event history record whose requestID is request_id."""
    deadline = time.monotonic() + _cap(ctx, _TRAIL_BUDGET_S)
    while True:
        token = None
        for _ in range(_PAGES):
            kw = {
                "StartTime": since,
                "EndTime": datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(minutes=5),
                "LookupAttributes": [
                    {"AttributeKey": "EventName", "AttributeValue": "TerminateSession"}
                ],
                "MaxResults": 50,
            }
            if token:
                kw["NextToken"] = token
            page = ct.lookup_events(**kw)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if record.get("requestID") == request_id:
                    return record
            token = page.get("NextToken")
            if not token:
                break
        if time.monotonic() > deadline:
            raise AssertionError(f"event history holds no TerminateSession record {request_id!r}")
        time.sleep(2.0)


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """TerminateSession on an idle Spark session is audited with the sessionId it was sent and the
    state it answered, and the session then ends TERMINATED.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-troubleshooting-cloudtrail.html
    """
    athena = ctx.client("athena")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-xsvc-atss-").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that omits it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-atss-")[:128]
    wg_arn = f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"
    role_name = ctx.unique_name("sim2real-xsvc-atss-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "athena.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role_name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": [
                    "athena:GetWorkGroup",
                    "athena:GetSession",
                    "athena:GetSessionStatus",
                    "athena:TerminateSession",
                    "athena:ListSessions",
                    "athena:StartCalculationExecution",
                    "athena:GetCalculationExecution",
                    "athena:GetCalculationExecutionStatus",
                    "athena:ListCalculationExecutions",
                    "athena:StopCalculationExecution",
                    "athena:ListExecutors",
                ],
                "Resource": wg_arn,
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:DescribeLogStreams",
                    "logs:PutLogEvents",
                ],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-athena*",
            },
            {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": "cloudwatch:PutMetricData",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"cloudwatch:namespace": "AmazonAthenaForApacheSpark"}
                },
            },
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="spark-session", PolicyDocument=json.dumps(permissions)
    )

    # A Spark workgroup's log group outlives DeleteWorkGroup; registered first, it is reaped last.
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_log_group(logGroupName=f"/aws-athena/{workgroup}"),
            "ResourceNotFoundException",
        )
    )
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/spark/"},
            "EngineVersion": {"SelectedEngineVersion": _ENGINE},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    started = _start_session(athena, workgroup, role_arn)
    session_id = started["SessionId"]
    ctx.on_cleanup(lambda: _end_session(ctx, athena, session_id))
    assert isinstance(session_id, str) and 1 <= len(session_id) <= 256, (
        f"StartSession returned session id of shape {session_id!r}"
    )
    idle = _session_state(ctx, athena, session_id, ("IDLE", "FAILED", "TERMINATED"))
    assert idle == "IDLE", f"the new session settled at {idle!r}, expected IDLE"

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    answered = athena.terminate_session(SessionId=session_id)
    answered_state = answered["State"]
    request_id = answered["ResponseMetadata"]["RequestId"]
    assert answered_state in ("TERMINATING", "TERMINATED"), (
        f"TerminateSession answered state {answered_state!r}"
    )
    ended = _session_state(ctx, athena, session_id, ("TERMINATED", "FAILED", "DEGRADED"))
    assert ended == "TERMINATED", f"the terminated session ended {ended!r}, expected TERMINATED"

    record = _trail_record(ctx, ct, since, request_id)
    head = (record.get("eventSource"), record.get("eventName"), record.get("readOnly"))
    assert head == ("athena.amazonaws.com", "TerminateSession", False), (
        f"the record is {head!r}, expected an athena TerminateSession write"
    )
    assert record.get("recipientAccountId") == ctx.account, (
        f"the record names recipient {record.get('recipientAccountId')!r}"
    )
    assert "errorCode" not in record, (
        f"the accepted call was audited with error {record.get('errorCode')!r}"
    )
    assert record.get("requestParameters") == {"sessionId": session_id}, (
        f"the record's requestParameters are {record.get('requestParameters')!r}, expected "
        f"exactly the sessionId sent"
    )
    assert record.get("responseElements") == {"state": answered_state}, (
        f"the record's responseElements are {record.get('responseElements')!r}, expected the "
        f"state the caller received, {answered_state!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
