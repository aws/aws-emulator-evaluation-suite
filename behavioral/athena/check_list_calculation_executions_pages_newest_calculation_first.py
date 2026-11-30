"""list-calculation-executions-pages-newest-calculation-first."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-calculation-executions-pages-newest-calculation-first"
GROUP = "pagination"
SERVICES = ["athena"]

_CODE = {"older": 'print("older-" + str(6 * 7))', "newer": 'print("newer-" + str(9 * 9))'}
_STDOUT = {"older": "older-42", "newer": "newer-81"}


def _wait(read, done, what, ctx, cap_s):
    """Poll ``read()`` until its value is in ``done``; fail naming ``what`` when time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(cap_s, max(left - 20.0, 5.0) if left else cap_s)
    while True:
        value = read()
        if value in done:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still {value!r} when its wait ran out")
        time.sleep(2.0)


def _retry_role(fn, what):
    """Call ``fn`` until a freshly created execution role is usable (IAM propagation), at most 8 tries."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidRequestException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise AssertionError(f"{what} kept refusing the new execution role: {exc}") from exc
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"{what} never ran")


def _drop_bucket(s3, bucket):
    """Empty and delete the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} object(s) were not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role, policy):
    for call in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _end_session(athena, session_id, ctx):
    """Terminate the session unless it already ended, and wait until it has, so nothing it uses
    is pulled from under it."""
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    return _wait(lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
                 {"TERMINATED", "FAILED"}, "the terminating session", ctx, cap_s=600.0)


def _execution_role(ctx, iam, bucket, workgroup):
    role = ctx.unique_name("sim2real-athena-calc-order-")
    wg_arn = f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnLike": {"aws:SourceArn": wg_arn}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    policy = "spark-session"
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    logs = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-athena"
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:DeleteObject"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": [
            "athena:GetWorkGroup", "athena:GetSession", "athena:GetSessionStatus",
            "athena:TerminateSession", "athena:StartCalculationExecution",
            "athena:GetCalculationExecution", "athena:GetCalculationExecutionStatus",
            "athena:GetCalculationExecutionCode", "athena:ListCalculationExecutions",
            "athena:StopCalculationExecution", "athena:ListExecutors"], "Resource": wg_arn},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:DescribeLogStreams", "logs:PutLogEvents"],
         "Resource": [f"{logs}:*", f"{logs}*:log-stream:*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(doc))
    return arn


def _listed_one_at_a_time(athena, session_id):
    ids, token = [], None
    for _ in range(20):
        kwargs = {"SessionId": session_id, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = athena.list_calculation_executions(**kwargs)
        ids.extend(c["CalculationExecutionId"] for c in page["Calculations"])
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError(f"ListCalculationExecutions still paging after 20 pages ({len(ids)} ids)")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListCalculationExecutions pages a session's calculations newest first, one per page, each
    once, and each listed id runs the code it was given, its stdout written to the results bucket.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListCalculationExecutions.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-athena-calc-order-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-athena-calc-order-wg-")
    role_arn = _execution_role(ctx, iam, bucket, workgroup)
    _retry_role(lambda: athena.create_work_group(
        Name=workgroup,
        Description="sim2real calculation listing order",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calc/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ), "CreateWorkGroup")
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    session_id = _retry_role(lambda: athena.start_session(
        WorkGroup=workgroup,
        Description="sim2real calculation listing order",
        EngineConfiguration={"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1},
        SessionIdleTimeoutInMinutes=10,
    )["SessionId"], "StartSession")
    ctx.on_cleanup(lambda: _end_session(athena, session_id, ctx))
    ready = _wait(lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
                  {"IDLE", "TERMINATED", "FAILED", "DEGRADED"}, "the new session", ctx, cap_s=300.0)
    assert ready == "IDLE", f"the session ended {ready!r} instead of becoming IDLE"

    calc_ids = {}
    for label in ("older", "newer"):
        cid = athena.start_calculation_execution(SessionId=session_id, CodeBlock=_CODE[label])[
            "CalculationExecutionId"
        ]
        state = _wait(lambda c=cid: athena.get_calculation_execution_status(
            CalculationExecutionId=c)["Status"]["State"],
            {"COMPLETED", "FAILED", "CANCELED"}, f"the {label} calculation", ctx, cap_s=180.0)
        assert state == "COMPLETED", f"the {label} calculation ended {state!r}"
        calc_ids[label] = cid

    listed = _listed_one_at_a_time(athena, session_id)
    assert listed == [calc_ids["newer"], calc_ids["older"]], (
        f"one-per-page listing gave {len(listed)} id(s) in order "
        f"{['newer' if i == calc_ids['newer'] else 'older' if i == calc_ids['older'] else '?' for i in listed]!r}; "
        "expected the newer calculation first, then the older"
    )
    whole = athena.list_calculation_executions(SessionId=session_id)["Calculations"]
    assert [c["CalculationExecutionId"] for c in whole] == listed, "an unpaged listing ordered differently"
    assert [c["Status"]["State"] for c in whole] == ["COMPLETED", "COMPLETED"], (
        f"listed states were {[c['Status']['State'] for c in whole]!r}"
    )

    for label, cid in calc_ids.items():
        code = athena.get_calculation_execution_code(CalculationExecutionId=cid)["CodeBlock"]
        assert code == _CODE[label], f"the {label} calculation holds code {code!r}"
        uri = athena.get_calculation_execution(CalculationExecutionId=cid)["Result"]["StdOutS3Uri"]
        parsed = urlparse(uri)
        assert parsed.scheme == "s3" and parsed.netloc == bucket, (
            f"the {label} stdout went to a {parsed.scheme!r} location outside the results bucket"
        )
        body = s3.get_object(Bucket=bucket, Key=parsed.path.lstrip("/"))["Body"].read().decode()
        assert body.strip() == _STDOUT[label], f"the {label} calculation printed {body!r}"

    ended = _end_session(athena, session_id, ctx)
    assert ended == "TERMINATED", f"the terminated session ended {ended!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
