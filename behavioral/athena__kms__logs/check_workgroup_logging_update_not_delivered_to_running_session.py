"""workgroup-logging-update-not-delivered-to-running-session."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'workgroup-logging-update-not-delivered-to-running-session'
GROUP = 'spark-session-logging'
SERVICES = ['athena', 'kms', 'logs']

_ENGINE = "Apache Spark version 3.5"
_PREFIX = "sess-"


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


def _until(ctx, read, done, what: str, cap_s: float):
    """Poll ``read`` until ``done`` holds, inside the check's remaining time; raise otherwise."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _cw(group: str) -> dict:
    return {"CloudWatchLoggingConfiguration": {
        "Enabled": True, "LogGroup": group, "LogStreamNamePrefix": _PREFIX,
    }}


def _close(athena, ctx, session_id: str) -> None:
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATING", "TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    _until(ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
           lambda s: s in ("TERMINATED", "FAILED"), "session still ending", 240)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _streams(logs, group: str) -> list[str]:
    found = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=_PREFIX)["logStreams"]
    return sorted(s["logStreamName"] for s in found)


def _events(logs, group: str, prefix: str, since_ms: int = 0) -> list[dict]:
    """Every event in ``group`` from streams under ``prefix`` stamped at or after ``since_ms``."""
    found, token = [], {}
    while True:
        page = logs.filter_log_events(logGroupName=group, logStreamNamePrefix=prefix,
                                      startTime=since_ms, **token)
        found += page["events"]
        if not page.get("nextToken"):
            return found
        token = {"nextToken": page["nextToken"]}


def _is_line(event: dict) -> bool:
    """A delivered Spark container line is a JSON object carrying the text under ``log``."""
    try:
        return bool(json.loads(event["message"]).get("log", "").strip())
    except (ValueError, AttributeError):
        return False


def _state(athena, session_id: str) -> str:
    return athena.get_session_status(SessionId=session_id)["Status"]["State"]


def _logging_group(athena, session_id: str):
    config = athena.get_session(SessionId=session_id).get("MonitoringConfiguration", {})
    return config.get("CloudWatchLoggingConfiguration", {}).get("LogGroup")


def _start(ctx, athena, workgroup: str) -> str:
    session_id = athena.start_session(
        WorkGroup=workgroup, EngineConfiguration={}, SessionIdleTimeoutInMinutes=15
    )["SessionId"]
    assert re.fullmatch(r"s-[0-9a-z]{16}", session_id), f"StartSession minted {session_id!r}"
    ctx.on_cleanup(lambda s=session_id: _close(athena, ctx, s))
    return session_id


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """After UpdateWorkGroup moves default CloudWatch logging to a new group, a session started
    before the update writes its output, including lines written after the update, to the old
    group and none of it to the new one, while a session started after the update logs there.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-logging-monitoring.html
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    athena = ctx.client("athena")
    base = f"/aws/athena/sessions/{ctx.unique_name('sim2real-xsvc-')}"
    before_group, after_group = f"{base}/before", f"{base}/after"
    arn_of = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:"
    role = ctx.unique_name("sim2real-xsvc-spark-")
    workgroup = ctx.unique_name("sim2real-xsvc-wg-")

    key_arn = kms.create_key(
        Description=f"sim2real-xsvc {CHECK}",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                 "Action": "kms:*", "Resource": "*"},
                {"Effect": "Allow", "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
                 "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*",
                            "kms:GenerateDataKey*", "kms:Describe*"],
                 "Resource": "*",
                 "Condition": {"ArnLike": {"kms:EncryptionContext:aws:logs:arn": f"{arn_of}{base}/*"}}},
            ],
        }),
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
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
                           "Action": "sts:AssumeRole",
                           "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="write-session-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                 "Resource": [f"{arn_of}{base}/*"]},
                {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
            ],
        }),
    )

    for group in (before_group, after_group):
        logs.create_log_group(logGroupName=group, kmsKeyId=key_arn, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))

    # Athena assumes the execution role at create time; a fresh role needs IAM propagation.
    for attempt in range(8):
        try:
            athena.create_work_group(
                Name=workgroup,
                Configuration={"EngineVersion": {"SelectedEngineVersion": _ENGINE},
                               "ExecutionRole": role_arn,
                               "MonitoringConfiguration": _cw(before_group)},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )

    running = ("IDLE", "BUSY")
    first = _start(ctx, athena, workgroup)

    athena.update_work_group(
        WorkGroup=workgroup,
        ConfigurationUpdates={"MonitoringConfiguration": _cw(after_group)},
    )
    updated_ms = int(time.time() * 1000)
    now = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"]
    default = now.get("MonitoringConfiguration", {}).get("CloudWatchLoggingConfiguration", {})
    assert default.get("LogGroup") == after_group, (
        f"GetWorkGroup reports default CloudWatch logging {default!r} after the update"
    )

    second = _start(ctx, athena, workgroup)
    for session_id in (first, second):
        state = _until(ctx, lambda i=session_id: _state(athena, i),
                       lambda s: s in running + ("FAILED", "DEGRADED", "TERMINATED"),
                       f"session {session_id} start", 600)
        assert state in running, f"session {session_id} settled in {state!r}"

    groups = (_logging_group(athena, first), _logging_group(athena, second))
    assert groups == (before_group, after_group), (
        f"GetSession reports log groups {groups!r} for the session started before and after"
    )

    def own(session_id: str) -> str:
        return f"{_PREFIX}/workgroups/{workgroup}/sessions/{session_id}/"

    new_events = _until(ctx, lambda: _events(logs, after_group, own(second)),
                        bool, "second session events in the updated group", 420)
    old_events = _until(ctx, lambda: _events(logs, before_group, own(first), updated_ms + 1),
                        bool, "first session events written after the update", 420)
    assert all(_is_line(e) for e in old_events + new_events), (
        f"delivered events are not session log lines: {(old_events + new_events)[:3]!r}"
    )

    strays = _events(logs, after_group, own(first))
    assert strays == [], f"the earlier session's output reached the updated group: {strays[:3]!r}"
    assert [n for n in _streams(logs, after_group) if first in n] == [], (
        "the updated group holds a stream of the session started before the update"
    )
    crossed = _events(logs, before_group, own(second))
    assert crossed == [], f"the later session's output reached the original group: {crossed[:3]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
