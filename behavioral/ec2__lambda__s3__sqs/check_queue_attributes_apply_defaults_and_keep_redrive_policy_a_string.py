"""queue-attributes-apply-defaults-and-keep-redrive-policy-a-string."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-attributes-apply-defaults-and-keep-redrive-policy-a-string"
GROUP = "queue"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A queue's attributes all come back as strings except RedrivePolicy's embedded maxReceiveCount, a
    JSON number inside the JSON string; omitted attributes return their documented defaults, and the
    KMS key id attribute stays absent under SQS-managed encryption."""
    sqs = ctx.client("sqs")
    dlq_url = sqs.create_queue(tags={"sim2real": CHECK}, QueueName=ctx.unique_name("sim2real-scn-dlq-"))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                              "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(
        QueueUrl=dlq_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    queue_url = sqs.create_queue(
        tags={"sim2real": CHECK},
        QueueName=ctx.unique_name("sim2real-scn-q-"),
        Attributes={
            "VisibilityTimeout": "600",
            "RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 3}),
        },
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                              "AWS.SimpleQueueService.NonExistentQueue"))

    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"])["Attributes"]

    # declared values survive, as strings
    assert attrs["VisibilityTimeout"] == "600", (
        f"VisibilityTimeout came back as {attrs['VisibilityTimeout']!r}, created as '600'"
    )
    assert isinstance(attrs["RedrivePolicy"], str), (
        f"RedrivePolicy came back as {type(attrs['RedrivePolicy']).__name__}; the attribute map is "
        f"map<string,string> and callers json.loads this value"
    )
    policy = json.loads(attrs["RedrivePolicy"])
    assert policy["deadLetterTargetArn"] == dlq_arn, (
        f"the redrive policy targets {policy['deadLetterTargetArn']!r}, created against {dlq_arn!r}"
    )
    assert policy["maxReceiveCount"] == 3, (
        f"maxReceiveCount inside the policy is {policy['maxReceiveCount']!r} of type "
        f"{type(policy['maxReceiveCount']).__name__}; it is a JSON NUMBER inside a string attribute, "
        f"which is the one place SQS does not stringify"
    )

    # derived values are computed, not echoed
    assert attrs["QueueArn"].endswith(":" + queue_url.rsplit("/", 1)[1]), (
        f"the queue's ARN {attrs['QueueArn']!r} does not end in the name its URL carries "
        f"({queue_url.rsplit('/', 1)[1]!r})"
    )

    # defaults are APPLIED for what was omitted
    assert attrs["DelaySeconds"] == "0", (
        f"DelaySeconds defaulted to {attrs['DelaySeconds']!r}, expected '0'"
    )
    assert attrs["MessageRetentionPeriod"] == "345600", (
        f"MessageRetentionPeriod defaulted to {attrs['MessageRetentionPeriod']!r}, expected the "
        f"documented four days as '345600'"
    )
    assert attrs["MaximumMessageSize"] == "1048576", (
        f"MaximumMessageSize defaulted to {attrs['MaximumMessageSize']!r}, expected '1048576'"
    )
    assert attrs["ReceiveMessageWaitTimeSeconds"] == "0", (
        f"ReceiveMessageWaitTimeSeconds defaulted to {attrs['ReceiveMessageWaitTimeSeconds']!r}, "
        f"expected '0' (short polling)"
    )
    assert attrs["SqsManagedSseEnabled"] == "true", (
        f"SqsManagedSseEnabled defaulted to {attrs['SqsManagedSseEnabled']!r}, expected 'true' — a "
        f"queue is encrypted at rest without asking"
    )

    # an omission stays an omission
    assert "KmsMasterKeyId" not in attrs, (
        f"GetQueueAttributes supplied KmsMasterKeyId {attrs.get('KmsMasterKeyId')!r} on a queue using "
        f"SQS-managed encryption; the key's ABSENCE is how a caller tells the two encryption modes "
        f"apart, and filling it in makes an SSE-SQS queue read as a customer-managed one"
    )

    # ...and it is not merely absent from `All`: naming it explicitly does not conjure it either
    named = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["KmsMasterKeyId"]
    ).get("Attributes", {})
    assert named == {}, (
        f"asking for KmsMasterKeyId by name returned {named!r}; an unset attribute has no value to "
        f"report"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only the resource's own
    ``not_found`` codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
