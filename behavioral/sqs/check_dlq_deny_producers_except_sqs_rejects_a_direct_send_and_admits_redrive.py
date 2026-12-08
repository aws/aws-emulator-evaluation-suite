"""dlq-deny-producers-except-sqs-rejects-a-direct-send-and-admits-redrive."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dlq-deny-producers-except-sqs-rejects-a-direct-send-and-admits-redrive"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_SESSION = "sim2real-dlq-producer"


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _producer_role(ctx, dlq_arn):
    """A role this account may assume whose only grant is SendMessage on the dead-letter queue."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dlqprod-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-to-dlq", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-to-dlq"), "NoSuchEntity"
    ))
    return arn


def _assume(ctx, role_arn):
    """Session keys for the role; AssumeRole is retried, with backoff, while the trust propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    raise AssertionError("unreachable")


def _send_outcome(sqs, url, body):
    """``(message id, None)`` when the send is accepted, ``(None, (code, message))`` when refused."""
    try:
        return sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"], None
    except ClientError as exc:
        return None, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])


def _drain(sqs, url, rounds=6):
    """Every message received from ``url`` over a few long polls, each deleted once read."""
    out = []
    for _ in range(rounds):
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["DeadLetterQueueSourceArn"],
        ).get("Messages", [])
        for m in msgs:
            out.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dead-letter queue policy denying sqs:SendMessage unless aws:SourceArn is an SQS queue of the
    account refuses a direct producer with an explicit deny, yet still receives redriven messages.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-least-privilege-policy.html
    """
    sqs = ctx.client("sqs")
    gone = "AWS.SimpleQueueService.NonExistentQueue"

    dlq_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-dlqdeny-dlq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url), gone))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "1"})
    src_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-dlqdeny-src-"),
        Attributes={"RedrivePolicy": redrive}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=src_url), gone))
    src_arn = sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role_arn = _producer_role(ctx, dlq_arn)
    producer = ctx.client("sqs", creds=_assume(ctx, role_arn))

    # Positive control: before the deny, the role's identity grant lets it send to the DLQ.
    for attempt in range(10):
        control_id, refused = _send_outcome(producer, dlq_url, "before-the-deny")
        if control_id:
            break
        assert refused[0] == "AccessDenied", f"the role's first send was refused as {refused!r}"
        time.sleep(min(2 * 2 ** attempt, 10))  # the role's inline grant is still propagating
    assert control_id, f"the role was never admitted before the deny: last refusal {refused!r}"
    seen = _drain(sqs, dlq_url, rounds=3)
    assert [m["MessageId"] for m in seen] == [control_id], f"the DLQ held {seen!r} before the deny"

    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyAnyProducersExceptSQS",
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "sqs:SendMessage",
            "Resource": dlq_arn,
            "Condition": {"ArnNotLike": {"aws:SourceArn": f"arn:aws:sqs:{ctx.region}:{ctx.account}:*"}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps(deny)})

    # The deny takes effect after propagation; a probe the old policy still admitted is noted.
    admitted = set()
    refused = None
    for attempt in range(10):
        probe_id, refused = _send_outcome(producer, dlq_url, f"direct-{attempt}")
        if refused:
            break
        admitted.add(probe_id)
        time.sleep(min(2 * 2 ** attempt, 10))  # queue policy propagation exposes no state to poll
    assert refused is not None, "every direct send under the deny was admitted"
    code, message = refused
    assert code == "AccessDenied", f"a direct send under the deny answered code {code!r}"
    # The caller and queue ARNs between the fixed parts are minted per run.
    assert (
        message.startswith("User: arn:aws:sts::")
        and " is not authorized to perform: sqs:sendmessage on resource: arn:aws:sqs:" in message
        and message.endswith(" with an explicit deny in a resource-based policy")
    ), f"a direct send under the deny answered message {message!r}"

    # Redrive: received once, the message moves to the DLQ on its next receive.
    sqs.send_message(QueueUrl=src_url, MessageBody="moved-by-redrive")
    first = sqs.receive_message(
        QueueUrl=src_url, MaxNumberOfMessages=1, WaitTimeSeconds=20, VisibilityTimeout=0
    ).get("Messages", [])
    assert [m["Body"] for m in first] == ["moved-by-redrive"], f"source queue returned {first!r}"
    landed = []
    for _ in range(15):
        again = sqs.receive_message(
            QueueUrl=src_url, MaxNumberOfMessages=1, WaitTimeSeconds=1, VisibilityTimeout=0
        ).get("Messages", [])
        assert again == [], f"a message past maxReceiveCount 1 was delivered again: {again!r}"
        landed = [m for m in _drain(sqs, dlq_url, rounds=1) if m["MessageId"] not in admitted]
        if landed:
            break
    assert [m["Body"] for m in landed] == ["moved-by-redrive"], (
        f"the DLQ held {[m['Body'] for m in landed]!r} besides admitted probes, expected the redrive"
    )
    origin = landed[0]["Attributes"].get("DeadLetterQueueSourceArn")
    assert origin == src_arn, f"DeadLetterQueueSourceArn was {origin!r}, expected the source queue"

    # Restore: with the policy removed, the identical direct send is admitted again.
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": ""})
    for attempt in range(10):
        restored_id, refused = _send_outcome(producer, dlq_url, "after-the-deny")
        if restored_id:
            break
        time.sleep(min(2 * 2 ** attempt, 10))  # queue policy propagation exposes no state to poll
    assert restored_id, f"the direct send stayed refused after the policy was removed: {refused!r}"
    tail = [m for m in _drain(sqs, dlq_url, rounds=3) if m["MessageId"] not in admitted]
    assert [m["Body"] for m in tail] == ["after-the-deny"], f"after restore the DLQ held {tail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
