"""domain-fifo-dead-letter-queue-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-fifo-dead-letter-queue-rejected"
GROUP = "dead-letter-queue"
SERVICES = ["customer-profiles", "sqs"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn):
    """The (code, message) of the refusal ``fn`` meets; a success raises with its answer."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, got {reply!r}")


def _granted_queue(ctx, sqs, name, attributes):
    """A queue whose policy lets Customer Profiles in this account send to it."""
    url = sqs.create_queue(QueueName=name, Attributes=attributes, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "profile.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url


def _create_domain_granted(profiles, **request):
    """CreateDomain, retried with bounded backoff while the queue policy just set takes effect."""
    for attempt in range(6):
        try:
            return profiles.create_domain(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FIFO queue is refused as a domain's dead-letter queue even when its policy grants the
    send, while a standard queue with the same grant is accepted.
    """
    sqs = ctx.client("sqs")
    profiles = ctx.client("customer-profiles")

    standard_url = _granted_queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-cpstd-"), {})
    fifo_url = _granted_queue(
        ctx, sqs, ctx.unique_name("sim2real-xsvc-cpfifo-") + ".fifo", {"FifoQueue": "true"}
    )

    control = ctx.unique_name("sim2real-xsvc-cpstd-")
    _create_domain_granted(profiles, DomainName=control, DefaultExpirationDays=4,
                           DeadLetterQueueUrl=standard_url, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=control),
                             "ResourceNotFoundException"))
    named = profiles.get_domain(DomainName=control).get("DeadLetterQueueUrl")
    assert named == standard_url, f"the standard-queue domain names {named!r}, not {standard_url!r}"

    domain = ctx.unique_name("sim2real-xsvc-cpfifo-")
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))
    code, message = _error_of(lambda: profiles.create_domain(
        DomainName=domain, DefaultExpirationDays=4, DeadLetterQueueUrl=fifo_url,
        Tags={"sim2real": CHECK},
    ))
    assert code == "BadRequestException", f"a FIFO dead-letter queue was refused with {code!r}"
    # The fixed text around the queue URL is graded; the URL itself carries account and run data.
    expected = (
        "Failed to publish test SQS message to your queue: <queue-url>. Please check if the queue "
        "has a policy that enables Amazon Connect Customer Profiles to send messages to it. "
    )
    assert (message or "").replace(fifo_url, "<queue-url>", 1) == expected, (
        f"refusal message was {message!r}, expected the text {expected!r}"
    )
    code, message = _error_of(lambda: profiles.get_domain(DomainName=domain))
    absent = (code, (message or "").replace(domain, "<domain>", 1))
    assert absent == ("ResourceNotFoundException", "Domain <domain> is not found"), (
        f"the refused FIFO domain reads as {code!r} {message!r}, not absent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
