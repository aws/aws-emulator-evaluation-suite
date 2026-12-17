"""start-session-token-reused-in-another-workgroup-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-token-reused-in-another-workgroup-rejected"
GROUP = "spark-sessions"
SERVICES = ["athena"]

_DPUS = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
_ENDED = ("TERMINATED", "FAILED")


def _cap(ctx, want_s):
    """want_s, trimmed to what the check has left minus a margin for the failure message."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 5.0))


def _wait_for(read, done, label, limit_s):
    """Read until done(value); return it, or raise quoting the last value seen."""
    end = time.monotonic() + limit_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{label}: last read {seen!r} after {limit_s:.0f}s")
        time.sleep(2.0)


def _refusal(call):
    """(Code, Message) of the ClientError call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-ath-xwg-")
    where = {}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **where)

    def empty_and_delete():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
                if keys:
                    left = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                    if left:
                        raise AssertionError(f"{len(left)} object(s) not deleted: {left[:2]!r}")
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    return name


def _role(ctx, bucket, workgroups):
    """An execution role Athena may assume, scoped to the bucket and the given workgroups."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ath-xwg-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_role)
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["athena:GetWorkGroup", "athena:GetSession", "athena:GetSessionStatus",
                    "athena:TerminateSession", "athena:StartCalculationExecution",
                    "athena:GetCalculationExecution", "athena:GetCalculationExecutionStatus"],
         "Resource": [f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{wg}"
                      for wg in workgroups]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="spark-session", PolicyDocument=json.dumps(grant))

    def drop_policy():
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="spark-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_policy)
    return arn


def _spark_workgroup(ctx, athena, name, role_arn, bucket):
    athena.create_work_group(
        Name=name,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/{name}/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop_workgroup():
        try:
            athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidRequestException",
                                                     "WorkGroup is not found."):
                raise

    ctx.on_cleanup(drop_workgroup)


def _session_ids(athena, workgroup):
    found, token = [], None
    while True:
        page = athena.list_sessions(WorkGroup=workgroup, **({"NextToken": token} if token else {}))
        found.extend(s["SessionId"] for s in page.get("Sessions", []))
        token = page.get("NextToken")
        if not token:
            return sorted(found)


def _end(athena, session_id):
    """Terminate the session and wait until it has ended."""
    athena.terminate_session(SessionId=session_id)
    _wait_for(lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
              lambda st: st in _ENDED, f"session {session_id} ending", 180.0)


def _open_session(ctx, athena, workgroup, token):
    """StartSession; retried only while Athena cannot yet assume the newly created role."""
    for attempt in range(8):
        try:
            sid = athena.start_session(WorkGroup=workgroup, EngineConfiguration=_DPUS,
                                       ClientRequestToken=token)["SessionId"]
        except ClientError as exc:
            if not exc.response["Error"]["Message"].startswith("Misconfigured service role") \
                    or attempt == 7:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
            continue
        ctx.on_cleanup(lambda s=sid: _end(athena, s))
        return sid
    raise AssertionError("StartSession: no attempt left")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A ClientRequestToken already used to start a session in one workgroup cannot start a session
    in another workgroup: StartSession is refused and nothing is started there, while a fresh token
    starts a session in that same workgroup.
    """
    athena = ctx.client("athena")
    bucket = _bucket(ctx)
    first_wg = ctx.unique_name("sim2real-ath-xwg-a-")
    other_wg = ctx.unique_name("sim2real-ath-xwg-b-")
    role_arn = _role(ctx, bucket, [first_wg, other_wg])
    _spark_workgroup(ctx, athena, first_wg, role_arn, bucket)
    _spark_workgroup(ctx, athena, other_wg, role_arn, bucket)

    token = uuid.uuid4().hex
    first_sid = _open_session(ctx, athena, first_wg, token)
    owner = athena.get_session(SessionId=first_sid)["WorkGroup"]
    assert owner == first_wg, f"the first session belongs to {owner!r}, expected {first_wg!r}"

    def reuse():
        answer = athena.start_session(WorkGroup=other_wg, EngineConfiguration=_DPUS,
                                      ClientRequestToken=token)
        if answer.get("SessionId") and answer["SessionId"] != first_sid:
            ctx.on_cleanup(lambda s=answer["SessionId"]: _end(athena, s))
        return answer

    got = _refusal(reuse)
    # The token stays bound to the first session, which the second workgroup does not own.
    assert got == ("InvalidRequestException", "The resourceGroup doesn't have access to the session."), (
        f"StartSession in a second workgroup with a used token answered {got!r}"
    )

    in_other = _session_ids(athena, other_wg)
    assert in_other == [], f"the refused workgroup lists {len(in_other)} session(s); expected none"
    still = athena.get_session(SessionId=first_sid)["WorkGroup"]
    assert still == first_wg, f"the first session moved to workgroup {still!r}"

    fresh_sid = _open_session(ctx, athena, other_wg, uuid.uuid4().hex)
    assert fresh_sid != first_sid, "a fresh token in the second workgroup returned the first session"
    listed = _wait_for(lambda: _session_ids(athena, other_wg), lambda ids: len(ids) >= 1,
                       "sessions listed in the second workgroup", _cap(ctx, 60.0))
    assert listed == [fresh_sid], (
        f"the second workgroup lists {len(listed)} session(s); expected only the fresh one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
