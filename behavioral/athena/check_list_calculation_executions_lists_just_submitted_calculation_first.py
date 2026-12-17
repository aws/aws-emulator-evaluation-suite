"""list-calculation-executions-lists-just-submitted-calculation-first."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-calculation-executions-lists-just-submitted-calculation-first"
GROUP = "pagination"
SERVICES = ["athena"]

_ENGINE = "PySpark engine version 3"
_FIRST = "print(8 * 8)"
_SECOND = "print(9 * 9)"


def _teardown(undo, *not_found):
    """A cleanup running ``undo``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s):
    """A poll cap of ``want_s`` seconds, shortened so the run's remaining time keeps a margin."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _until(ctx, read, stop, label, want_s):
    """Read until ``stop(value)`` holds and return the value; raise naming ``label`` on timeout."""
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if stop(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {value!r} when its wait ended")
        time.sleep(2.0)


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if keys:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise AssertionError(f"{len(failed)} object(s) survived DeleteObjects")
    s3.delete_bucket(Bucket=bucket)


def _drop_log_group(logs, name, want_s=90.0):
    """Delete the Spark session's log group until three reads in a row no longer find it."""
    deadline = time.monotonic() + want_s
    misses = 0
    while misses < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(group["logGroupName"] == name for group in found):
            misses = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"the session log group kept coming back for {want_s:.0f} s")
            time.sleep(2.0)


def _spark_role(ctx, iam, bucket, workgroup):
    """A role only Athena in this account may assume, reaching the bucket and the session logs."""
    name = ctx.unique_name("sim2real-athena-lcerw-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-athena/{workgroup}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogStreams"],
         "Resource": [group, f"{group}:*"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="spark-session", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="spark-session"), "NoSuchEntity"))
    return arn


def _while_role_settles(call, label):
    """Repeat ``call`` while the new role has not reached Athena yet, at most 8 attempts."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"{label} never ran")


def _state(athena, session_id):
    return athena.get_session_status(SessionId=session_id)["Status"]["State"]


def _close_session(athena, session_id, want_s=150.0):
    """Terminate the session if it is still up and wait for TERMINATED, so its role stays usable."""
    if _state(athena, session_id) not in ("TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    # A fixed bound: in cleanup the body's remaining time no longer applies.
    deadline = time.monotonic() + want_s
    while True:
        state = _state(athena, session_id)
        if state in ("TERMINATED", "FAILED"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"the session still {state!r} {want_s:.0f} s after TerminateSession")
        time.sleep(2.0)


def _as_uuid(value, what):
    """Return ``value`` after asserting it is a lowercase canonical UUID, as Athena issues ids."""
    assert isinstance(value, str) and value, f"{what} came back {value!r}"
    try:
        canonical = str(uuid.UUID(value))
    except ValueError:
        canonical = None
    assert canonical == value, f"{what} is not a lowercase canonical UUID: {value!r}"
    return value


def _calc_state(athena, calc_id):
    return athena.get_calculation_execution_status(CalculationExecutionId=calc_id)["Status"]["State"]


def _settled(ctx, athena, calc_id):
    return _until(ctx, lambda: _calc_state(athena, calc_id),
                  lambda s: s in ("COMPLETED", "FAILED", "CANCELED"), "a calculation", 240.0)


def _summaries(athena, session_id):
    """Every calculation of the session, in the order the listing pages give them."""
    found, token = [], None
    for _ in range(10):
        extra = {"NextToken": token} if token else {}
        page = athena.list_calculation_executions(SessionId=session_id, MaxResults=100, **extra)
        found.extend(page["Calculations"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"the listing was still paging after 10 pages ({len(found)} calculations)")


def _ids(summaries):
    return [s["CalculationExecutionId"] for s in summaries]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A calculation submitted to a session is listed by ListCalculationExecutions, once it appears,
    ahead of the session's earlier one, and keeps that place once it has completed.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListCalculationExecutions.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-athena-lcerw-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-athena-lcerw-wg-")
    role_arn = _spark_role(ctx, iam, bucket, workgroup)
    _while_role_settles(lambda: athena.create_work_group(
        Name=workgroup,
        Description="sim2real calculation read after write",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": _ENGINE},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calculations/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ), "CreateWorkGroup")
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws-athena/{workgroup}"))

    session_id = _while_role_settles(lambda: athena.start_session(
        WorkGroup=workgroup,
        Description="sim2real calculation read after write",
        EngineConfiguration={"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1},
        SessionIdleTimeoutInMinutes=10,
    )["SessionId"], "StartSession")
    ctx.on_cleanup(lambda: _close_session(athena, session_id))
    _as_uuid(session_id, "the StartSession SessionId")
    ready = _until(ctx, lambda: _state(athena, session_id),
                   lambda s: s in ("IDLE", "TERMINATED", "FAILED", "DEGRADED"), "the new session", 420.0)
    assert ready == "IDLE", f"the session settled at {ready!r} instead of IDLE"

    first = athena.start_calculation_execution(SessionId=session_id, CodeBlock=_FIRST)[
        "CalculationExecutionId"
    ]
    _as_uuid(first, "the first CalculationExecutionId")
    first_state = _settled(ctx, athena, first)
    assert first_state == "COMPLETED", f"the first calculation ended {first_state!r}"

    # Listed once it appears, read while the calculation may still be running.
    second = athena.start_calculation_execution(SessionId=session_id, CodeBlock=_SECOND)[
        "CalculationExecutionId"
    ]
    _as_uuid(second, "the second CalculationExecutionId")
    early = _until(ctx, lambda: _summaries(athena, session_id), lambda got: second in _ids(got),
                   "the listing without the just-submitted calculation", 60.0)
    assert _ids(early) == [second, first], (
        f"once the new calculation appeared the session listed {len(early)} calculation(s); "
        f"just-submitted first, then the earlier one: {_ids(early) == [second, first]!r}"
    )
    done_first, fresh = early[1]["Status"], early[0]["Status"]
    assert done_first["State"] == "COMPLETED", f"the earlier calculation was listed {done_first['State']!r}"
    assert done_first["CompletionDateTime"] <= fresh["SubmissionDateTime"], (
        "the just-submitted calculation was listed as submitted before the earlier one had completed"
    )

    second_state = _settled(ctx, athena, second)
    assert second_state == "COMPLETED", f"the second calculation ended {second_state!r}"
    late = _until(ctx, lambda: _summaries(athena, session_id),
                  lambda got: [s["Status"]["State"] for s in got] == ["COMPLETED", "COMPLETED"],
                  "the listed states", 60.0)
    assert _ids(late) == [second, first], (
        f"once both had completed the order changed: just-submitted first is {_ids(late)[:1] == [second]!r}"
    )
    assert late[0]["Status"]["SubmissionDateTime"] == fresh["SubmissionDateTime"], (
        "the listed submission time of the second calculation moved once it had completed"
    )

    ended = _close_session(athena, session_id, 300.0)
    assert ended == "TERMINATED", f"the session ended {ended!r} after TerminateSession"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
