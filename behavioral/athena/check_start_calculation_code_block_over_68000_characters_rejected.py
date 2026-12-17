"""start-calculation-code-block-over-68000-characters-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-calculation-code-block-over-68000-characters-rejected"
GROUP = "error-semantics"
SERVICES = ["athena"]

_LIMIT = 68000
_DPUS = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
_ENDED = {"COMPLETED", "FAILED", "CANCELED"}
_NO_WORKGROUP = ("InvalidRequestException", "WorkGroup is not found.")


def _undo(fn, *gone_codes):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """The (code, message) a refused call raises with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 20.0))


def _until(ctx, read, done, want_s: float, what: str):
    """Re-read ``read()`` every 2 s until ``done(value)``; raise naming the last value."""
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2.0)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"{len(errors)} result object(s) were not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_workgroup(athena, name: str) -> None:
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != _NO_WORKGROUP:
            raise


def _workgroup_gone(athena, name: str) -> None:
    """Raise while the workgroup, and so a session that may use the role or bucket, remains."""
    try:
        athena.get_work_group(WorkGroup=name)
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) == _NO_WORKGROUP:
            return
        raise
    raise AssertionError("the workgroup still exists, so its role and bucket are kept")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _spark_estate(ctx):
    """A results bucket, an execution role scoped to it and a PySpark workgroup, all torn down."""
    s3, iam, athena = ctx.client("s3"), ctx.client("iam"), ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-athlim-wg-")
    bucket = ctx.unique_name("sim2real-athlim-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_undo(lambda: (_workgroup_gone(athena, workgroup), _empty_bucket(s3, bucket)),
                          "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-athlim-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: (_workgroup_gone(athena, workgroup), _drop_role(iam, role)),
                          "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["athena:GetWorkGroup", "athena:GetSessionStatus",
                                       "athena:GetCalculationExecution"],
         "Resource": f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="results-access", PolicyDocument=json.dumps(access))

    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/spark/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_workgroup(athena, workgroup))
    return athena, s3, workgroup


def _close_session(ctx, athena, session_id: str) -> None:
    """Let every calculation end, terminate the session and wait until it has ended."""
    _until(ctx, lambda: [c["Status"]["State"] for c in athena.list_calculation_executions(
        SessionId=session_id, MaxResults=100)["Calculations"]],
        lambda states: all(s in _ENDED for s in states), 120.0, "the session's calculations")
    for attempt in range(6):
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in ("TERMINATED", "FAILED"):
            return
        try:
            athena.terminate_session(SessionId=session_id)
            break
        except ClientError as exc:
            # A terminate racing the session's own update is refused; it is sent again once idle.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 5:
                raise
            time.sleep(2.0 * (attempt + 1))
    _until(ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
           lambda s: s in ("TERMINATED", "FAILED"), 120.0, "session termination")


def _idle_session(ctx, athena, workgroup: str) -> str:
    for attempt in range(8):
        try:
            session_id = athena.start_session(
                WorkGroup=workgroup, EngineConfiguration=_DPUS, SessionIdleTimeoutInMinutes=15,
            )["SessionId"]
            break
        except ClientError as exc:
            # A role created moments ago is refused until IAM has propagated it.
            message = exc.response["Error"].get("Message", "")
            if not message.startswith("Misconfigured service role") or attempt == 7:
                raise
            time.sleep(min(3.0 * 1.5 ** attempt, 20.0))
    ctx.on_cleanup(lambda: _close_session(ctx, athena, session_id))
    state = _until(ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
                   lambda s: s in ("IDLE", "FAILED", "DEGRADED", "TERMINATED"), 200.0, "session start")
    assert state == "IDLE", f"the session ended at {state!r} instead of becoming IDLE"
    return session_id


def _code_of_length(length: int) -> str:
    """Python printing 42, padded with a trailing comment to exactly ``length`` characters."""
    head = "print(6 * 7)\n#"
    return head + "x" * (length - len(head))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CodeBlock of exactly 68000 characters runs and prints its output, while one character more
    is refused with a length validation error and starts no calculation in the session.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-troubleshooting-code-block-size-limit.html
    """
    athena, s3, workgroup = _spark_estate(ctx)
    session_id = _idle_session(ctx, athena, workgroup)

    at_limit = _code_of_length(_LIMIT)
    assert len(at_limit) == _LIMIT, f"the at-limit block is {len(at_limit)} characters"
    calc_id = athena.start_calculation_execution(SessionId=session_id, CodeBlock=at_limit)[
        "CalculationExecutionId"]
    assert isinstance(calc_id, str) and 1 <= len(calc_id) <= 36, (
        f"the calculation id {calc_id!r} is outside the documented 1-36 characters")
    state = _until(
        ctx, lambda: athena.get_calculation_execution_status(CalculationExecutionId=calc_id)[
            "Status"]["State"], lambda s: s in _ENDED, 150.0, "the at-limit calculation")
    assert state == "COMPLETED", f"the 68000-character calculation ended {state!r}, not COMPLETED"

    stored = athena.get_calculation_execution_code(CalculationExecutionId=calc_id)["CodeBlock"]
    assert stored == at_limit, (
        f"the stored code is {len(stored)} characters and differs from the {_LIMIT} sent")
    stdout_uri = athena.get_calculation_execution(CalculationExecutionId=calc_id)["Result"][
        "StdOutS3Uri"]
    where = urlparse(stdout_uri)
    assert where.scheme == "s3", f"the stdout location {stdout_uri!r} is not an s3 URI"
    printed = s3.get_object(Bucket=where.netloc, Key=where.path.lstrip("/"))["Body"].read().decode()
    assert printed.strip() == "42", f"the at-limit calculation printed {printed!r}, expected '42'"

    over = _code_of_length(_LIMIT + 1)
    refused = _refusal(lambda: athena.start_calculation_execution(SessionId=session_id, CodeBlock=over))
    expected = ("InvalidRequestException",
                f"1 validation error detected: Value '{over}' at 'codeBlock' failed to satisfy "
                f"constraint: Member must have length less than or equal to {_LIMIT}")
    assert refused == expected, (
        f"the {_LIMIT + 1}-character block was refused with {refused[0]!r} and a "
        f"{len(refused[1] or '')}-character message starting {(refused[1] or '')[:160]!r}")

    listed, token = [], {}
    for _ in range(20):
        page = athena.list_calculation_executions(SessionId=session_id, **token)
        listed.extend(c["CalculationExecutionId"] for c in page["Calculations"])
        if not page.get("NextToken"):
            break
        token = {"NextToken": page["NextToken"]}
    assert listed == [calc_id], (
        f"the session lists {listed!r}; only the at-limit calculation was expected")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
