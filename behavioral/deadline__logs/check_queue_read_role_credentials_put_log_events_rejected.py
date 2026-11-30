"""queue-read-role-credentials-put-log-events-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-read-role-credentials-put-log-events-rejected"
GROUP = "cross-service"
SERVICES = ["deadline", "iam", "logs", "sts"]

_TAG = {"sim2real": "deadline-queue-log-write-denied"}
_POLICY_NAME = "queue-log-read-write"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 20.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(interval_s)


def _drop_queue(dl, farm_id: str, queue_id: str) -> None:
    """DeleteQueue, then wait for GetQueue to report the queue gone."""
    dl.delete_queue(farmId=farm_id, queueId=queue_id)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            dl.get_queue(farmId=farm_id, queueId=queue_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("queue still readable 20 s after DeleteQueue")


def _role_with_write(ctx, iam, farm_arn: str, groups_arn: str) -> str:
    """A queue role allowed to read and write the farm's log groups.

    Besides the Deadline principals it trusts this account, so a direct session shows the
    role itself may write.
    """
    name = ctx.unique_name("sim2real-xsvc-dlw-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Principal": {"Service": ["credentials.deadline.amazonaws.com",
                                       "deadline.amazonaws.com"]},
             "Action": "sts:AssumeRole",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                           "ArnEquals": {"aws:SourceArn": farm_arn}}},
            {"Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:GetLogEvents", "logs:PutLogEvents"],
                       "Resource": groups_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY_NAME), "NoSuchEntity"))
    return arn


def _retrying(call, retry_code: str):
    """``call()``, retried with backoff while ``retry_code`` reflects IAM propagation."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("unreachable")


def _keys(creds: dict) -> dict:
    return {"aws_access_key_id": creds.get("accessKeyId") or creds["AccessKeyId"],
            "aws_secret_access_key": creds.get("secretAccessKey") or creds["SecretAccessKey"],
            "aws_session_token": creds.get("sessionToken") or creds["SessionToken"]}


def _events(logs, group: str, stream: str) -> list[str]:
    page = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True)
    return [e["message"] for e in page["events"]]


def _poll(read, done, budget_s: float, what: str):
    """``read()`` until ``done(result)``; raises naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}; last {result!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """AssumeQueueRoleForRead credentials are scoped down to read-only: PutLogEvents into the
    queue's log group is denied by the session policy, though the queue role itself may write.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_AssumeQueueRoleForRead.html
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    sts = ctx.client("sts")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    farm_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"
    groups_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm_id}/*"
    role_arn = _role_with_write(ctx, iam, farm_arn, groups_arn)

    queue_name = ctx.unique_name("sim2real-xsvc-q-")
    queue_id = _retrying(lambda: dl.create_queue(farmId=farm_id, displayName=queue_name,
                                                 roleArn=role_arn, tags=_TAG)["queueId"],
                         "ValidationException")
    group = f"/aws/deadline/{farm_id}/{queue_id}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    ctx.on_cleanup(_teardown(lambda: _drop_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))
    _poll(lambda: [g["logGroupName"] for g in
                   logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]],
          lambda got: group in got, 120, "the queue's log group to exist")
    stream = ctx.unique_name("session-")
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # Positive control: a direct session of the same role writes into the queue's log group.
    direct = _retrying(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="direct-writer"),
                       "AccessDenied")["Credentials"]
    writer = ctx.client("logs", creds=_keys(direct))
    allowed = f"written by the queue role {ctx.unique_name('')}"
    _retrying(lambda: writer.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": allowed}]),
        "AccessDeniedException")
    seen = _poll(lambda: _events(logs, group, stream), lambda m: allowed in m, 60,
                 "the queue role's own write")
    assert seen == [allowed], f"stream after the role's write: {seen!r}"

    read = ctx.client("deadline").assume_queue_role_for_read(farmId=farm_id, queueId=queue_id)
    reader_keys = _keys(read["credentials"])
    reader = ctx.client("logs", creds=reader_keys)
    principal = ctx.client("sts", creds=reader_keys).get_caller_identity()["Arn"]
    refused = f"written by the read session {ctx.unique_name('')}"
    try:
        reader.put_log_events(logGroupName=group, logStreamName=stream,
                              logEvents=[{"timestamp": int(time.time() * 1000), "message": refused}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("PutLogEvents with AssumeQueueRoleForRead credentials succeeded")
    resource = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:log-stream:{stream}"
    expected = ("AccessDeniedException",
                f"User: {principal} is not authorized to perform: logs:PutLogEvents on resource: "
                f"{resource} because no session policy allows the logs:PutLogEvents action")
    assert got == expected, (
        f"read-session write answered {got[0]!r} "
        f"{got[1].replace(ctx.account, '<account>').replace(farm_id, '<farm>')!r}"
    )

    # The refused event is absent, and the same read session still reads the stream.
    after = _events(logs, group, stream)
    assert after == [allowed], f"stream after the refused write: {after!r}"
    through_reader = _poll(lambda: _events(reader, group, stream), lambda m: bool(m), 60,
                           "the stream through the read session")
    assert through_reader == [allowed], f"read session sees {through_reader!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
