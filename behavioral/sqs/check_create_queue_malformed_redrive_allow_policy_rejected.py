"""create-queue-malformed-redrive-allow-policy-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-malformed-redrive-allow-policy-rejected"
GROUP = "dead-letter-queues"
SERVICES = ["sqs"]

_REFUSAL = (
    "Invalid value for the parameter RedriveAllowPolicy. Reason: Amazon SQS can't create the "
    "redrive allow policy, as it’s in an unsupported format."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str, int]:
    """(Code, Message, HTTP status) of the ClientError ``fn`` raises. An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue refuses a RedriveAllowPolicy that is empty, lacks redrivePermission, gives
    sourceQueueArns as a string or is not JSON, creating no queue; the well-formed policy is kept.
    """
    sqs = ctx.client("sqs")
    source = f"arn:aws:sqs:{ctx.region}:{ctx.account}:x"
    malformed = {
        "empty-object": "{}",
        "no-permission": json.dumps({"sourceQueueArns": [source]}),
        "arns-as-string": json.dumps({"redrivePermission": "byQueue", "sourceQueueArns": source}),
        "not-json": '{"redrivePermission":"allowAll"',
    }

    good_name = ctx.unique_name("sim2real-behav-rap-ok-")
    good_policy = json.dumps({"redrivePermission": "byQueue", "sourceQueueArns": [source]})
    good_url = sqs.create_queue(
        QueueName=good_name, Attributes={"RedriveAllowPolicy": good_policy},
        tags={"sim2real": "sqs-redrive-allow-policy"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=good_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert good_url.endswith(f"/{good_name}"), f"CreateQueue returned QueueUrl {good_url!r}"
    stored = sqs.get_queue_attributes(QueueUrl=good_url, AttributeNames=["RedriveAllowPolicy"])["Attributes"]
    assert json.loads(stored["RedriveAllowPolicy"]) == json.loads(good_policy), (
        f"the well-formed policy read back as {stored.get('RedriveAllowPolicy')!r}")

    for label, policy in malformed.items():
        name = ctx.unique_name(f"sim2real-behav-rap-{label}-")
        # Registered before the create so a wrongly accepted queue is still deleted.
        ctx.on_cleanup(_teardown(lambda n=name: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=n)["QueueUrl"]),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        got = _error(lambda n=name, p=policy: sqs.create_queue(
            QueueName=n, Attributes={"RedriveAllowPolicy": p}, tags={"sim2real": "sqs-redrive-allow-policy"}))
        assert got == ("InvalidAttributeValue", _REFUSAL, 400), (
            f"RedriveAllowPolicy {label} ({policy!r}) was answered {got!r}")
        absent = _error(lambda n=name: sqs.get_queue_url(QueueName=n))
        assert absent == ("AWS.SimpleQueueService.NonExistentQueue",
                          "The specified queue does not exist.", 400), (
            f"after the refused {label} create, GetQueueUrl answered {absent!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
