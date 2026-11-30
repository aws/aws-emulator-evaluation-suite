"""create-domain-with-dlq-closed-to-profiles-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-dlq-closed-to-profiles-rejected"
GROUP = "dead-letter"
SERVICES = ["customer-profiles", "sqs"]

_PUBLISH_HEAD = "Failed to publish test SQS message to your queue: "
_PUBLISH_TAIL = (
    ". Please check if the queue has a policy that enables Amazon Connect Customer Profiles "
    "to send messages to it. "
)
_MISSING_HEAD = "Domain "
_MISSING_TAIL = " is not found"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateDomain refuses a dead-letter queue whose policy does not let Customer Profiles send,
    creates no domain, and accepts the identical request once the queue grants SendMessage.
    """
    sqs = ctx.client("sqs")
    cp = ctx.client("customer-profiles")

    queue = ctx.unique_name("sim2real-xsvc-cpclosed-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    domain = ctx.unique_name("sim2real-xsvc-cpdom-").replace(".", "-")
    # Registered before the refused call: a target that wrongly accepts it leaves a domain behind.
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )

    def create():
        return cp.create_domain(
            DomainName=domain, DefaultExpirationDays=1, DeadLetterQueueUrl=url, Tags={"sim2real": CHECK}
        )

    code, message = _refusal(create)
    assert code == "BadRequestException", f"CreateDomain with a closed queue answered code {code!r}"
    assert message.startswith(_PUBLISH_HEAD) and message.endswith(_PUBLISH_TAIL), (
        f"CreateDomain with a closed queue answered message {message!r}"
    )
    named = message[len(_PUBLISH_HEAD) : len(message) - len(_PUBLISH_TAIL)]
    assert named == url, "the refusal names a queue URL other than the one sent"

    code, message = _refusal(lambda: cp.get_domain(DomainName=domain))
    assert code == "ResourceNotFoundException", f"after the refusal GetDomain answered code {code!r}"
    assert message.startswith(_MISSING_HEAD) and message.endswith(_MISSING_TAIL), (
        f"after the refusal GetDomain answered message {message!r}"
    )
    named = message[len(_MISSING_HEAD) : len(message) - len(_MISSING_TAIL)]
    assert named == domain, "the not-found message names a domain other than the one requested"

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ProfilesMaySend",
                "Effect": "Allow",
                "Principal": {"Service": "profile.amazonaws.com"},
                "Action": "SQS:SendMessage",
                "Resource": arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    created = create()
    assert created["DeadLetterQueueUrl"] == url, (
        f"CreateDomain echoed DeadLetterQueueUrl {created.get('DeadLetterQueueUrl')!r}"
    )
    read = cp.get_domain(DomainName=domain)
    assert read["DomainName"] == domain and read.get("DeadLetterQueueUrl") == url, (
        f"GetDomain after the granted create returned name {read.get('DomainName')!r}, "
        f"queue {read.get('DeadLetterQueueUrl')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
