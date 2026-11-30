"""queue-without-role-read-credentials-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-without-role-read-credentials-rejected"
GROUP = "cross-service"
SERVICES = ["deadline", "iam", "logs"]

_TAG = {"sim2real": "deadline-queue-no-role"}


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


def _delete_queue(dl, farm_id: str, queue_id: str) -> None:
    """Delete the queue and poll until GetQueue answers not-found."""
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


def _queue_role(ctx, iam, farm_arn: str, log_prefix_arn: str) -> str:
    """A queue role the Deadline credentials service may assume for this farm only."""
    name = ctx.unique_name("sim2real-xsvc-dlq-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["credentials.deadline.amazonaws.com",
                                      "deadline.amazonaws.com"]},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "ArnEquals": {"aws:SourceArn": farm_arn}},
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["logs:GetLogEvents"],
                       "Resource": log_prefix_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="queue-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-logs"), "NoSuchEntity"))
    return arn


def _attach_role(dl, farm_id: str, queue_id: str, role_arn: str) -> None:
    """UpdateQueue with the role, retried while its trust policy propagates to the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            dl.update_queue(farmId=farm_id, queueId=queue_id, roleArn=role_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _read_credentials(dl, farm_id: str, queue_id: str) -> dict:
    """AssumeQueueRoleForRead, retried while the new role's trust propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            creds = dl.assume_queue_role_for_read(farmId=farm_id, queueId=queue_id)["credentials"]
            return {"aws_access_key_id": creds["accessKeyId"],
                    "aws_secret_access_key": creds["secretAccessKey"],
                    "aws_session_token": creds["sessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("unreachable")


def _messages(logs, group: str, stream: str) -> list[str]:
    out = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True)
    return [e["message"] for e in out["events"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """AssumeQueueRoleForRead on a queue with no role is refused and vends nothing; once
    UpdateQueue sets a role, the same call vends credentials that read the queue's job logs.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_AssumeQueueRoleForRead.html
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    farm_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"
    log_prefix_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm_id}/*"
    role_arn = _queue_role(ctx, iam, farm_arn, log_prefix_arn)

    queue_id = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name("sim2real-xsvc-q-"),
                               tags=_TAG)["queueId"]
    group = f"/aws/deadline/{farm_id}/{queue_id}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    ctx.on_cleanup(_teardown(lambda: _delete_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))
    assert "roleArn" not in dl.get_queue(farmId=farm_id, queueId=queue_id), "queue reports a role"

    try:
        vended = dl.assume_queue_role_for_read(farmId=farm_id, queueId=queue_id)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"credentials vended for a queue with no role: {sorted(vended)!r}")
    expected = ("ValidationException", "Required parameter Queue.queueRoleArn is not provided.")
    assert got == expected, f"role-less queue answered {got!r}"

    _attach_role(dl, farm_id, queue_id, role_arn)
    assert dl.get_queue(farmId=farm_id, queueId=queue_id).get("roleArn") == role_arn, (
        "UpdateQueue did not set the queue role")
    _poll(lambda: [g["logGroupName"] for g in
                   logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]],
          lambda found: group in found, 120, "the queue's log group to exist")
    stream = ctx.unique_name("session-")
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    line = f"task finished {ctx.unique_name('')}"
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": line}])
    reader = ctx.client("logs", creds=_read_credentials(dl, farm_id, queue_id))
    seen = _poll(lambda: _messages(reader, group, stream), lambda m: bool(m), 60,
                 "the job log event through the restored read credentials")
    assert seen == [line], f"restored read credentials returned {seen!r}, expected {[line]!r}"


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
