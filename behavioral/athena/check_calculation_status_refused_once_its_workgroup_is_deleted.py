"""calculation-status-refused-once-its-workgroup-is-deleted."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "calculation-status-refused-once-its-workgroup-is-deleted"
GROUP = "spark-calculations"
SERVICES = ["athena"]

_DPUS = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
_CODE = "print(sum(range(1, 101)))"
_GONE_WG = ("InvalidRequestException", "WorkGroup is not found.")


def _limit(ctx, want_s):
    """want_s, or what the check has left minus a margin so a wait fails with its own message."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 5.0))


def _until(read, ok, label, limit_s):
    """Read until ok(value) and return the value; raise quoting the last value read."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: still {value!r} after {limit_s:.0f}s")
        time.sleep(2.0)


def _refused(call):
    """(Code, Message) of the error call() raises; a successful call raises instead."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but answered {out!r}")


def _workgroup_read(athena, name):
    """("present", state) while GetWorkGroup answers, else the (Code, Message) it is refused with."""
    try:
        return "present", athena.get_work_group(WorkGroup=name)["WorkGroup"]["State"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


def _results_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-ath-calc-")
    loc = {}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        loc["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **loc)

    def remove():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    errs = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                    if errs:
                        raise AssertionError(f"{len(errs)} result object(s) kept: {errs[:2]!r}")
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(remove)
    return name


def _session_role(ctx, bucket, workgroup):
    """A role Athena assumes for the session, limited to the results bucket and the workgroup."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ath-calc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_role)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["athena:GetWorkGroup", "athena:GetSession", "athena:GetSessionStatus",
                    "athena:TerminateSession", "athena:StartCalculationExecution",
                    "athena:GetCalculationExecution", "athena:GetCalculationExecutionStatus"],
         "Resource": f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="calc-access", PolicyDocument=json.dumps(doc))

    def drop_policy():
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="calc-access")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_policy)
    return arn


def _session_state(athena, sid):
    return athena.get_session_status(SessionId=sid)["Status"]["State"]


def _terminate(athena, sid, ended):
    """Terminate the session and wait for it to end, once; ``ended`` records the sessions done."""
    if sid in ended:
        return
    try:
        athena.terminate_session(SessionId=sid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        ended.add(sid)
        return
    _until(lambda: _session_state(athena, sid), lambda s: s in ("TERMINATED", "FAILED"),
           "session ending", 180.0)
    ended.add(sid)


def _start_session(ctx, athena, workgroup, ended):
    """StartSession, retried only while Athena cannot yet assume the newly created role."""
    for attempt in range(8):
        try:
            sid = athena.start_session(WorkGroup=workgroup, EngineConfiguration=_DPUS)["SessionId"]
        except ClientError as exc:
            if not exc.response["Error"]["Message"].startswith("Misconfigured service role") \
                    or attempt == 7:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
            continue
        ctx.on_cleanup(lambda s=sid: _terminate(athena, s, ended))
        return sid
    raise AssertionError("StartSession: no attempt left")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A completed calculation writes its stdout to the workgroup's results location and its status
    stays readable after its session ends, but GetCalculationExecutionStatus on it is refused once
    the workgroup is deleted.
    """
    athena, s3 = ctx.client("athena"), ctx.client("s3")
    bucket = _results_bucket(ctx, s3)
    workgroup = ctx.unique_name("sim2real-ath-calc-")
    role_arn = _session_role(ctx, bucket, workgroup)
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calc/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop_workgroup():
        try:
            athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != _GONE_WG:
                raise

    ctx.on_cleanup(drop_workgroup)

    ended: set[str] = set()
    sid = _start_session(ctx, athena, workgroup, ended)
    state = _until(lambda: _session_state(athena, sid),
                   lambda s: s in ("IDLE", "FAILED", "TERMINATED", "DEGRADED"),
                   "session start", _limit(ctx, 240.0))
    assert state == "IDLE", f"the session settled at {state!r}, expected IDLE"

    calc_id = athena.start_calculation_execution(SessionId=sid, CodeBlock=_CODE)[
        "CalculationExecutionId"]
    status = _until(
        lambda: athena.get_calculation_execution_status(CalculationExecutionId=calc_id)["Status"],
        lambda st: st["State"] in ("COMPLETED", "FAILED", "CANCELED"),
        "calculation run", _limit(ctx, 180.0))
    assert status["State"] == "COMPLETED", f"the calculation ended {status!r}, expected COMPLETED"

    result = athena.get_calculation_execution(CalculationExecutionId=calc_id)["Result"]
    where = urlparse(result["StdOutS3Uri"])
    assert (where.scheme, where.netloc) == ("s3", bucket), (
        f"stdout was written to scheme {where.scheme!r} bucket {where.netloc!r}, expected {bucket!r}"
    )
    assert where.path.lstrip("/").startswith("calc/"), (
        f"stdout key {where.path!r} is outside the workgroup's results prefix calc/"
    )
    printed = s3.get_object(Bucket=where.netloc, Key=where.path.lstrip("/"))["Body"].read()
    assert printed.decode().strip() == str(sum(range(1, 101))), (
        f"the calculation's stdout reads {printed[:200]!r}, expected the sum 5050"
    )

    _terminate(athena, sid, ended)
    after_end = athena.get_calculation_execution_status(CalculationExecutionId=calc_id)["Status"]
    assert after_end["State"] == "COMPLETED", (
        f"after the session ended the calculation reads {after_end['State']!r}, expected COMPLETED"
    )

    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    gone = _until(lambda: _workgroup_read(athena, workgroup), lambda r: r[0] != "present",
                  "workgroup deletion", _limit(ctx, 60.0))
    assert gone == _GONE_WG, f"GetWorkGroup on the deleted workgroup answered {gone!r}"

    got = _refused(lambda: athena.get_calculation_execution_status(CalculationExecutionId=calc_id))
    # Athena answers a calculation it no longer resolves with its generic authorization refusal.
    assert got == ("InvalidRequestException", "Not authorized to make this request."), (
        f"GetCalculationExecutionStatus after the workgroup was deleted answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
