"""terminate-session-event-records-session-id."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-session-event-records-session-id"
GROUP = "eventing"
SERVICES = ["athena", "cloudtrail"]

# Event history surfaces a management event minutes after the call; this bounds that wait.
_EVENT_BUDGET_S = 900.0
# A Spark session takes a few minutes to provision its coordinator.
_SESSION_BUDGET_S = 600.0
_PAGE_LIMIT = 20
_ENGINE = {"CoordinatorDpuSize": 1, "DefaultExecutorDpuSize": 1, "MaxConcurrentDpus": 2}
_SETTLED = {"IDLE", "BUSY", "FAILED", "DEGRADED", "TERMINATED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _session_state(athena, session_id: str, done, budget_s: float) -> str:
    """Poll GetSessionStatus until ``done(state)``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if done(state):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"session was still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _end_session(ctx, athena, session_id: str) -> None:
    """Terminate the session and wait until it is TERMINATED, so its workgroup can go."""
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    _session_state(athena, session_id, lambda s: s in ("TERMINATED", "FAILED"), _cap(ctx, 240.0, 5.0))


def _find_event(ct, name: str, since, matches, budget_s: float) -> dict:
    """Poll event history for the first ``name`` record ``matches`` accepts; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        token = None
        for _ in range(_PAGE_LIMIT):
            kw = {
                "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}],
                "StartTime": since,
            }
            if token:
                kw["NextToken"] = token
            page = ct.lookup_events(**kw)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if matches(record):
                    return record
            token = page.get("NextToken")
            if not token:
                break
        if time.monotonic() > deadline:
            raise AssertionError(f"no {name} record for this run's session within {budget_s:.0f}s")
        time.sleep(2)


def _start_session(athena, workgroup: str):
    """StartSession, retried while the new execution role is not yet assumable."""
    for attempt in range(8):
        try:
            return athena.start_session(WorkGroup=workgroup, EngineConfiguration=_ENGINE,
                                        SessionIdleTimeoutInMinutes=15)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("StartSession was never attempted")


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CloudTrail records TerminateSession with the sessionId the call named and the state it
    answered, and StartSession with the id it returned; the session ends TERMINATED.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-troubleshooting-cloudtrail.html
    """
    athena = ctx.client("athena")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    workgroup = ctx.unique_name("sim2real-xsvc-spark-")
    role = ctx.unique_name("sim2real-xsvc-spark-")[:64]
    bucket = ctx.unique_name("sim2real-xsvc-spark-").lower()

    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["athena:GetWorkGroup", "athena:GetSessionStatus", "athena:GetSession"],
         "Resource": f"arn:{partition}:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "AmazonAthenaForApacheSpark"}}},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="spark-session", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="spark-session"),
                             "NoSuchEntity"))

    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/spark/"},
            "ExecutionRole": role_arn,
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    session_id = _start_session(athena, workgroup)["SessionId"]
    ctx.on_cleanup(lambda: _end_session(ctx, athena, session_id))
    assert re.fullmatch(r"[0-9a-f-]{36}", session_id), f"SessionId has an unexpected form: {session_id!r}"

    ready = _session_state(athena, session_id, lambda s: s in _SETTLED, _cap(ctx, _SESSION_BUDGET_S))
    status = athena.get_session_status(SessionId=session_id)["Status"]
    assert ready == "IDLE", (
        f"the new session settled at {ready!r}, expected 'IDLE': {status.get('StateChangeReason')!r}"
    )

    answered = athena.terminate_session(SessionId=session_id)["State"]
    assert answered in ("TERMINATING", "TERMINATED"), f"TerminateSession answered state {answered!r}"
    final = _session_state(athena, session_id, lambda s: s in ("TERMINATED", "FAILED"), _cap(ctx, 240.0))
    assert final == "TERMINATED", f"the terminated session ended {final!r}"

    ended = _find_event(
        ct, "TerminateSession", since,
        lambda r: (r.get("requestParameters") or {}).get("sessionId") == session_id,
        _cap(ctx, _EVENT_BUDGET_S),
    )
    assert ended["eventSource"] == "athena.amazonaws.com", f"eventSource was {ended['eventSource']!r}"
    assert ended["readOnly"] is False, f"readOnly was {ended['readOnly']!r} for TerminateSession"
    assert "errorCode" not in ended, f"the accepted call was recorded with errorCode {ended.get('errorCode')!r}"
    assert set(ended["requestParameters"]) == {"sessionId"}, (
        f"requestParameters held {sorted(ended['requestParameters'])!r}, expected only sessionId"
    )
    recorded = (ended.get("responseElements") or {}).get("state")
    assert recorded == answered, f"responseElements.state was {recorded!r}, the call answered {answered!r}"

    started = _find_event(
        ct, "StartSession", since,
        lambda r: (r.get("responseElements") or {}).get("sessionId") == session_id,
        _cap(ctx, _EVENT_BUDGET_S),
    )
    assert started["requestParameters"].get("workGroup") == workgroup, (
        f"StartSession was recorded for workGroup {started['requestParameters'].get('workGroup')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
