"""queue-read-role-credentials-read-queue-log-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-read-role-credentials-read-queue-log-events"
GROUP = "cross-service"
SERVICES = ["deadline", "iam", "logs"]

_TAG = {"sim2real": "deadline-queue-log-read"}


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


def _create_queue(ctx, dl, farm_id: str, role_arn: str) -> str:
    """CreateQueue, retried while the new role's trust policy propagates to the service."""
    name = ctx.unique_name("sim2real-xsvc-q-")
    delay = 2.0
    for attempt in range(10):
        try:
            return dl.create_queue(farmId=farm_id, displayName=name, roleArn=role_arn,
                                   tags=_TAG)["queueId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("unreachable")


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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Credentials from AssumeQueueRoleForRead read the job log events in the queue's own log group,
    the path Deadline Cloud's CLI and monitor take to show job logs.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/security-iam-service-roles.html
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    farm_arn = f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"
    log_prefix_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm_id}/*"
    role_arn = _queue_role(ctx, iam, farm_arn, log_prefix_arn)

    queue_id = _create_queue(ctx, dl, farm_id, role_arn)
    group = f"/aws/deadline/{farm_id}/{queue_id}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    ctx.on_cleanup(_teardown(lambda: _delete_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))

    names = _poll(lambda: [g["logGroupName"] for g in
                           logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]],
                  lambda got: group in got, 120, "the queue's log group to exist")
    assert names == [group], f"log groups under the queue prefix: {names!r}, expected only the queue's"

    stream = ctx.unique_name("session-")
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    lines = [f"frame {i} rendered {ctx.unique_name('')}" for i in range(3)]
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": now_ms + i, "message": m}
                                   for i, m in enumerate(lines)])

    reader = ctx.client("logs", creds=_read_credentials(dl, farm_id, queue_id))
    got = _poll(lambda: _messages(reader, group, stream), lambda m: len(m) >= len(lines), 60,
                "the job log events through the queue read credentials")
    assert got == lines, f"queue read credentials returned {got!r}, expected {lines!r}"

    who = ctx.client("sts", creds=_read_credentials(dl, farm_id, queue_id)).get_caller_identity()
    role_name = role_arn.rsplit("/", 1)[1]
    prefix = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/"
    assert who["Arn"].startswith(prefix), (
        f"read credentials resolve to a principal of shape {who['Arn'].split(':')[-1].split('/')[0]!r}"
        f" with {len(who['Arn'])} chars, expected a session of the queue role"
    )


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
