"""start-session-idle-timeout-over-480-minutes-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-idle-timeout-over-480-minutes-rejected"
GROUP = "spark-session-validation"
SERVICES = ["athena"]

ENGINE = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
SESSION_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _budget(ctx, cap_s):
    """cap_s, shortened to what the check has left minus a margin for its failure message."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _poll(read, done, label, budget_s):
    """Read until done(value) holds; raise with the last value once budget_s is spent."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label}: last read {value!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _refusal(call):
    """(code, message, status) of the refused call; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call succeeded: {result!r}")


def _session_ids(athena, workgroup):
    ids, token = [], None
    while True:
        page = athena.list_sessions(WorkGroup=workgroup, **({"NextToken": token} if token else {}))
        ids += [s["SessionId"] for s in page.get("Sessions", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


def _spark_workgroup(ctx, s3, iam, athena):
    """A Spark workgroup with its own results bucket and an execution role scoped to both."""
    label = [{"Key": "sim2real", "Value": CHECK}]
    bucket = ctx.unique_name("sim2real-ath-idl-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)

    def empty_and_drop():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise AssertionError(f"bucket objects not deleted: {failed[:3]!r}")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(empty_and_drop)

    workgroup = ctx.unique_name("sim2real-ath-idl-")
    role = ctx.unique_name("sim2real-ath-idl-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["athena:GetWorkGroup", "athena:GetSession", "athena:GetSessionStatus",
                    "athena:TerminateSession"],
         "Resource": f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="spark-session", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="spark-session"))

    athena.create_work_group(
        Name=workgroup, Tags=label,
        Configuration={"EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
                       "ExecutionRole": role_arn,
                       "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/out/"}})
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))
    return workgroup


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartSession refuses SessionIdleTimeoutInMinutes 481, one above the documented 480, and starts
    nothing, while the same request at 480 starts a session in the workgroup.
    """
    s3, iam, athena = ctx.client("s3"), ctx.client("iam"), ctx.client("athena")
    workgroup = _spark_workgroup(ctx, s3, iam, athena)

    def end(sid):
        athena.terminate_session(SessionId=sid)
        _poll(lambda: athena.get_session_status(SessionId=sid)["Status"]["State"],
              lambda st: st in ("TERMINATED", "FAILED"), "session teardown", 180.0)

    def start(minutes):
        return athena.start_session(WorkGroup=workgroup, EngineConfiguration=ENGINE,
                                    SessionIdleTimeoutInMinutes=minutes,
                                    ClientRequestToken=uuid.uuid4().hex)

    def start_over_limit():
        out = start(481)
        ctx.on_cleanup(lambda sid=out["SessionId"]: end(sid))
        return out

    got = _refusal(start_over_limit)
    assert got == (
        "InvalidRequestException",
        "1 validation error detected: Value at 'sessionIdleTimeoutInMinutes' failed to satisfy"
        " constraint: Member must have value less than or equal to 480",
        400,
    ), f"481 minutes answered {got!r}"
    assert _session_ids(athena, workgroup) == [], "the refused request left a session in the workgroup"

    started = None
    for attempt in range(8):
        try:
            started = start(480)
            break
        except ClientError as exc:
            # A just-created execution role reaches Athena after a delay no API reports.
            if "role" not in exc.response["Error"]["Message"].lower() or attempt == 7:
                raise
            time.sleep(min(2.0 * 1.7 ** attempt, 15.0))
    sid = started["SessionId"]
    ctx.on_cleanup(lambda: end(sid))
    assert SESSION_ID.fullmatch(sid), f"SessionId is not a UUID: {sid!r}"
    owner = athena.get_session(SessionId=sid)["WorkGroup"]
    assert owner == workgroup, f"the 480-minute session belongs to {owner!r}, not the check's workgroup"
    listed = _poll(lambda: _session_ids(athena, workgroup), lambda ids: len(ids) >= 1,
                   "sessions in the workgroup", _budget(ctx, 60.0))
    assert listed == [sid], f"the workgroup lists {len(listed)} session(s); expected only the 480-minute one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
