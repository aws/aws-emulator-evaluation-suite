"""policy-principal-limit-counts-distinct-principals."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-principal-limit-counts-distinct-principals"
GROUP = "policy-limits"
SERVICES = ["sqs", "iam"]

_UNRESOLVED = "Invalid value for the parameter Policy."
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put_policy(ctx, sqs, url: str, policy: dict) -> None:
    """SetQueueAttributes(Policy), re-sent only while SQS cannot yet resolve a new role."""
    delay = 1.0
    for attempt in range(8):
        try:
            sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidAttributeValue", _UNRESOLVED):
                raise
            left = ctx.time_left()
            if attempt == 7 or (left is not None and left < delay + 30):
                raise AssertionError(f"SQS kept refusing the policy's principals: {err!r}") from exc
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the request was accepted, expected a refusal")


def _stored_principal(sqs, url: str):
    policy = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"].get("Policy")
    statements = json.loads(policy or "{}").get("Statement", [])
    assert len(statements) == 1, f"expected one stored statement, read {statements!r}"
    return statements[0].get("Principal", {}).get("AWS")


def _policy(queue_arn: str, principals: list[str]) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnPrincipalsMaySend", "Effect": "Allow",
            "Principal": {"AWS": principals},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
        }],
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The 50-principal statement limit counts distinct principals: 60 entries repeating the account
    collapse to its one root ARN, 60 entries naming 50 sessions store exactly those 50, and 61
    entries naming 51 sessions are refused as 51 principals, leaving the stored 50 in place.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/quotas-policies.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-sqsdup-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-behav-dupq-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}"
    root = f"arn:aws:iam::{ctx.account}:root"

    _put_policy(ctx, sqs, url, _policy(queue_arn, [root, ctx.account] * 30))
    collapsed = _stored_principal(sqs, url)
    assert collapsed == root, (
        f"60 entries naming only this account (root ARN and bare id) stored as {collapsed!r}, "
        f"expected the single root ARN string")

    sessions = [f"arn:aws:sts::{ctx.account}:assumed-role/{role}/caller-{i:02d}" for i in range(51)]
    _put_policy(ctx, sqs, url, _policy(queue_arn, sessions[:50] + sessions[:10]))
    stored = _stored_principal(sqs, url)
    assert isinstance(stored, list) and sorted(stored) == sorted(sessions[:50]), (
        f"60 entries naming 50 distinct sessions stored {len(stored or [])} principal(s): {stored!r}")

    over = json.dumps(_policy(queue_arn, sessions + sessions[:10]))
    refused = _refusal(lambda: sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": over}))
    assert refused == (
        "InvalidAttributeValue",
        "Invalid value for the parameter 51 principals were found in a statement from the "
        "submitted policy, max allowed is 50.",
    ), f"61 entries naming 51 distinct sessions answered {refused!r}"
    kept = _stored_principal(sqs, url)
    assert isinstance(kept, list) and sorted(kept) == sorted(sessions[:50]), (
        f"after the refused 51-principal policy the queue stores {len(kept or [])} principal(s), "
        f"expected the earlier 50")

    sent = sqs.send_message(QueueUrl=url, MessageBody="owner-still-sends")
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10).get("Messages", [])
    assert [m["MessageId"] for m in got] == [sent["MessageId"]], (
        f"the queue under the 50-principal policy returned {got!r} after one send")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
