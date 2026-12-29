"""queue-policy-naming-one-role-session-admits-it-and-a-sibling-session-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-policy-naming-one-role-session-admits-it-and-a-sibling-session-rejected"
GROUP = "session-principals"
SERVICES = ["iam", "sqs", "sts"]

_PROPAGATION_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 90.0))


def _session(sts, role_arn: str, name: str) -> dict:
    """AssumeRole, retried only while a new role's trust is refused, bounded at ten attempts."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=name, DurationSeconds=900)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError("unreachable")


def _send_outcome(sqs, url: str, body: str):
    """SendMessage's MessageId, or the (code, message) that refused it."""
    try:
        return sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _denial(session_arn: str, queue_arn: str) -> tuple:
    """The refusal SQS gives a same-account session that no policy lets send to the queue."""
    return ("AccessDenied",
            f"User: {session_arn} is not authorized to perform: sqs:sendmessage on resource: "
            f"{queue_arn} because no identity-based policy allows the sqs:sendmessage action")


def _until_sent(sqs, url: str, body: str, denied: tuple, budget_s: float, about: str) -> str:
    """Repeat SendMessage while it gets ``denied``, the policy not yet in force; raises on timeout."""
    end = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = _send_outcome(sqs, url, body)
        if isinstance(got, str):
            return got
        if got != denied or time.monotonic() >= end:
            raise AssertionError(f"{about}: SendMessage still refused after {budget_s:.0f}s: {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _bodies(sqs, url: str, want: set, budget_s: float) -> set:
    """Receive (and delete) until every body in ``want`` arrived; returns every distinct body seen."""
    end = time.monotonic() + budget_s
    seen: set = set()
    while not want <= seen:
        if time.monotonic() >= end:
            raise AssertionError(f"queue delivered {sorted(seen)!r}; still missing {sorted(want - seen)!r}")
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   VisibilityTimeout=60).get("Messages", [])
        for m in msgs:
            seen.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


def _policy(queue_arn: str, principals: list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "SessionSend", "Effect": "Allow", "Principal": {"AWS": principals},
        "Action": "sqs:SendMessage", "Resource": queue_arn}]})


def _set_policy(sqs, url: str, policy: str) -> None:
    """SetQueueAttributes, retried while SQS does not yet resolve a new principal."""
    pause = 2.0
    for attempt in range(10):
        try:
            sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": policy})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAttributeValue" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)


def _creds(assumed: dict) -> dict:
    c = assumed["Credentials"]
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A queue policy whose Principal is one assumed-role session ARN lets that session send, while
    another session of the same role is refused AccessDenied until the policy names it too.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sts = ctx.client("sts")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-xsvc-sessprinc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"CreateRole returned {role_arn!r} for role {role_name!r}"

    queue_name = ctx.unique_name("sim2real-xsvc-sessq-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{queue_name}", (
        f"GetQueueAttributes returned QueueArn {queue_arn!r} for queue {queue_name!r}")

    granted_name, other_name = "granted-session", "sibling-session"
    granted = _session(sts, role_arn, granted_name)
    other = _session(sts, role_arn, other_name)
    granted_arn = granted["AssumedRoleUser"]["Arn"]
    other_arn = other["AssumedRoleUser"]["Arn"]
    for name, arn in ((granted_name, granted_arn), (other_name, other_arn)):
        assert arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{name}", (
            f"AssumeRole returned session ARN {arn!r} for session {name!r}")
    granted_sqs = ctx.client("sqs", creds=_creds(granted))
    other_sqs = ctx.client("sqs", creds=_creds(other))

    _set_policy(sqs, url, _policy(queue_arn, [granted_arn]))
    budget = _budget(ctx, _PROPAGATION_S)
    _until_sent(granted_sqs, url, "from-granted", _denial(granted_arn, queue_arn), budget,
                "the session the policy names")

    refused = _send_outcome(other_sqs, url, "from-sibling")
    expected = _denial(other_arn, queue_arn)
    assert refused == expected, (
        f"a session of the same role that the queue policy does not name got {refused!r}; "
        f"expected {expected!r}")

    delivered = _bodies(sqs, url, {"from-granted"}, budget)
    assert "from-sibling" not in delivered, (
        f"the refused send was delivered anyway; the queue held {sorted(delivered)!r}")

    # The one change: the policy names the sibling session as well.
    _set_policy(sqs, url, _policy(queue_arn, [granted_arn, other_arn]))
    _until_sent(other_sqs, url, "from-sibling", _denial(other_arn, queue_arn), budget,
                "the sibling once the policy names it")
    _bodies(sqs, url, {"from-sibling"}, budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
