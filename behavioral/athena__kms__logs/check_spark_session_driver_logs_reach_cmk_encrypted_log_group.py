"""spark-session-driver-logs-reach-cmk-encrypted-log-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'spark-session-driver-logs-reach-cmk-encrypted-log-group'
GROUP = 'spark-session-logging'
SERVICES = ['athena', 'kms', 'logs']

_ENGINE = "Apache Spark version 3.5"
_PREFIX = "drv-"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 90))


def _wait_for(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + _bounded(ctx, cap_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _key_policy(account: str, region: str, group_arn: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "LogsEncryptsOneGroup",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{region}.amazonaws.com"},
                "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*",
                           "kms:GenerateDataKey*", "kms:Describe*"],
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": group_arn}},
            },
        ],
    })


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _end_session(athena, ctx, session_id: str) -> None:
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATING", "TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    _wait_for(
        ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
        lambda s: s in ("TERMINATED", "FAILED"), "session teardown", 240,
    )


def _create_workgroup(ctx, athena, name: str, role_arn: str) -> None:
    # Athena assumes the execution role at create time; a fresh role needs IAM propagation.
    for attempt in range(8):
        try:
            athena.create_work_group(
                Name=name,
                Configuration={"EngineVersion": {"SelectedEngineVersion": _ENGINE},
                               "ExecutionRole": role_arn,
                               # A session may set its own logging only when this is off.
                               "EnforceWorkGroupConfiguration": False},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Spark session started with CloudWatch logging enabled writes its driver output to the
    named log group created with a customer key, in streams under the prefix, session id and
    SPARK_DRIVER, and the group still names that key once the output has arrived.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-logging-monitoring.html
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    athena = ctx.client("athena")
    group = f"/aws/athena/sessions/{ctx.unique_name('sim2real-xsvc-')}"
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    role = ctx.unique_name("sim2real-xsvc-spark-")
    workgroup = ctx.unique_name("sim2real-xsvc-wg-")

    key_arn = kms.create_key(
        Description=f"sim2real-xsvc {CHECK}",
        Policy=_key_policy(ctx.account, ctx.region, group_arn),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "athena.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="session-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                 "Resource": [group_arn, f"{group_arn}:*"]},
                {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
            ],
        }),
    )

    logs.create_log_group(logGroupName=group, kmsKeyId=key_arn, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    held = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    assert [(g["logGroupName"], g.get("kmsKeyId")) for g in held] == [(group, key_arn)], (
        f"the log group reads back as {[(g['logGroupName'], g.get('kmsKeyId')) for g in held]!r}"
    )

    _create_workgroup(ctx, athena, workgroup, role_arn)
    ctx.on_cleanup(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )

    session_id = athena.start_session(
        WorkGroup=workgroup,
        EngineConfiguration={},
        MonitoringConfiguration={"CloudWatchLoggingConfiguration": {
            "Enabled": True, "LogGroup": group, "LogStreamNamePrefix": _PREFIX,
        }},
        SessionIdleTimeoutInMinutes=15,
    )["SessionId"]
    ctx.on_cleanup(lambda s=session_id: _end_session(athena, ctx, s))
    assert re.fullmatch(r"s-[0-9a-z]{16}", session_id), f"StartSession minted {session_id!r}"

    state = _wait_for(
        ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
        lambda s: s in ("IDLE", "BUSY", "FAILED", "DEGRADED", "TERMINATED"), "session start", 600,
    )
    assert state in ("IDLE", "BUSY"), f"the session settled in {state!r}, not a running state"

    described = athena.get_session(SessionId=session_id)["MonitoringConfiguration"]
    cw = described.get("CloudWatchLoggingConfiguration", {})
    assert (cw.get("Enabled"), cw.get("LogGroup")) == (True, group), (
        f"GetSession reports CloudWatch logging {cw!r}"
    )

    def streams():
        return logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=_PREFIX)["logStreams"]

    found = _wait_for(ctx, streams, bool, "log streams under the session prefix", 420)
    names = sorted(s["logStreamName"] for s in found)
    assert all(session_id in n for n in names), (
        f"streams under the prefix do not all carry the session id: {names!r}"
    )

    driver = f"{_PREFIX}/workgroups/{workgroup}/sessions/{session_id}/SPARK_DRIVER/"

    def events():
        found, token = [], {}
        while True:
            page = logs.filter_log_events(logGroupName=group, logStreamNamePrefix=driver, **token)
            found += page["events"]
            if not page.get("nextToken"):
                return found
            token = {"nextToken": page["nextToken"]}

    def spark_lines(batch):
        return [json.loads(e["message"])["log"] for e in batch
                if "org.apache.spark" in json.loads(e["message"])["log"]]

    lines = _wait_for(ctx, events, lambda b: bool(spark_lines(b)), "Spark driver log lines", 300)
    sources = sorted({e["logStreamName"] for e in lines})
    assert set(sources) <= {f"{driver}stdout", f"{driver}stderr"}, (
        f"driver events came from streams {sources!r}"
    )

    after = [(g["logGroupName"], g.get("kmsKeyId"))
             for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
    assert after == [(group, key_arn)], f"once the output arrived the group reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
