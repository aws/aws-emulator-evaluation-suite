"""dlq-deny-non-sqs-producers-refuses-direct-send-but-admits-redrive."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dlq-deny-non-sqs-producers-refuses-direct-send-but-admits-redrive"
GROUP = "queue-policy"
SERVICES = ["sqs"]

_SESSION = "sim2real-dlq-producer"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _producer_session(ctx, role_arn):
    """Credentials of the producer role; AssumeRole is retried only while its trust propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _send_until(producer, url, accepted_wanted, label):
    """Send fresh bodies until a send is accepted (True) or refused (False); returns
    (accepted bodies, refused body, error) across the propagation of a policy change."""
    accepted = []
    for attempt in range(20):
        body = f"{label}-{attempt}"
        try:
            producer.send_message(QueueUrl=url, MessageBody=body)
            accepted.append(body)
            if accepted_wanted:
                return accepted, None, None
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if not accepted_wanted:
                return accepted, body, exc.response["Error"]
        time.sleep(min(2 + attempt, 8))
    raise AssertionError(f"the {label} sends never settled; accepted {accepted!r}")


def _collect(sqs, url, until, *, budget_s=90.0):
    """Receive-and-delete from ``url`` until ``until(bodies)``; returns {body: attributes}."""
    seen = {}
    deadline = time.monotonic() + budget_s
    while not until(seen):
        assert time.monotonic() < deadline, f"within {budget_s} s the queue yielded only {sorted(seen)!r}"
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, MessageSystemAttributeNames=["All"]
        ).get("Messages", []):
            seen[m["Body"]] = m["Attributes"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


def _drain_empty(sqs, url, *, budget_s=90.0):
    """Receive-and-delete until a receive comes back empty while the queue counts no visible and no
    in-flight message; returns every body drained on the way."""
    drained = []
    zero = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
        for m in msgs:
            drained.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(zero))["Attributes"]
        if not msgs and counts == zero:
            return drained
        assert time.monotonic() < deadline, f"within {budget_s} s the queue still reports {counts!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dead-letter queue policy denying SendMessage unless aws:SourceArn is an SQS queue of the
    account refuses a direct producer, yet its source queue still moves an exhausted message in.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-least-privilege-policy.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    account, region = ctx.account, ctx.region
    no_queue = "AWS.SimpleQueueService.NonExistentQueue"

    dlq_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-guarded-dlq-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=dlq_url: sqs.delete_queue(QueueUrl=u), no_queue))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    src_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-guarded-src-"),
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=src_url: sqs.delete_queue(QueueUrl=u), no_queue))
    src_arn = sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-dlq-producer-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: _remove_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send-to-dlq", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn}]}))
    producer = ctx.client("sqs", creds=_producer_session(ctx, role_arn))

    # Positive control: with no queue policy the role's own grant lets it send to the DLQ.
    before, _, _ = _send_until(producer, dlq_url, True, "direct-before")
    _collect(sqs, dlq_url, lambda seen: before[-1] in seen)

    guard = {"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyAnyProducersExceptSQS", "Effect": "Deny",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sqs:SendMessage", "Resource": dlq_arn,
        "Condition": {"ArnNotLike": {"aws:SourceArn": f"arn:aws:sqs:{region}:{account}:*"}}}]}
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps(guard)})
    stored = json.loads(sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["Policy"])["Attributes"]["Policy"])
    assert stored["Statement"][0]["Condition"] == guard["Statement"][0]["Condition"], f"stored policy {stored!r}"

    leaked, refused_body, err = _send_until(producer, dlq_url, False, "direct-guarded")
    caller = f"arn:aws:sts::{account}:assumed-role/{role}/{_SESSION}"
    assert (err["Code"], err["Message"]) == (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: sqs:sendmessage on resource: {dlq_arn} "
        f"with an explicit deny in a resource-based policy",
    ), f"a direct send under the deny statement gave {err!r}"

    # SQS itself moves a message received past maxReceiveCount into the guarded DLQ.
    sqs.send_message(QueueUrl=src_url, MessageBody="exhausted-order")
    deadline = time.monotonic() + 60
    while True:
        got = sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=1, WaitTimeSeconds=2,
                                  VisibilityTimeout=0).get("Messages", [])
        if got:
            break
        assert time.monotonic() < deadline, "the message sent to the source queue never arrived"
    assert got[0]["Body"] == "exhausted-order", f"source queue returned {got[0]['Body']!r}"

    def moved(seen):
        # Receiving again past maxReceiveCount is what makes SQS move the message.
        sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=1, WaitTimeSeconds=1, VisibilityTimeout=0)
        return "exhausted-order" in seen

    dead = _collect(sqs, dlq_url, moved, budget_s=120)
    assert dead["exhausted-order"]["DeadLetterQueueSourceArn"] == src_arn, (
        f"the moved message names source {dead['exhausted-order'].get('DeadLetterQueueSourceArn')!r}"
    )

    # Restore: without the deny the same producer sends to the DLQ again.
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": ""})
    after, _, _ = _send_until(producer, dlq_url, True, "direct-after")
    back = _collect(sqs, dlq_url, lambda seen: after[-1] in seen)
    assert after[-1] in back, f"the restored direct send was not received: {sorted(back)!r}"

    # The restored send arriving bounds the absence: drain the DLQ to empty, then grade every body
    # it ever yielded after the deny went on.
    rest = _drain_empty(sqs, dlq_url)
    delivered = list(dead) + list(back) + rest
    assert refused_body not in delivered, f"the refused direct send reached the DLQ: {sorted(delivered)!r}"
    allowed = set(leaked) | set(after) | {"exhausted-order"}
    assert set(delivered) <= allowed, f"unexpected DLQ bodies {sorted(set(delivered) - allowed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
