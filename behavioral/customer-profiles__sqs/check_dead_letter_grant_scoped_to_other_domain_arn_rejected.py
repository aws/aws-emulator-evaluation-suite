"""dead-letter-grant-scoped-to-other-domain-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-letter-grant-scoped-to-other-domain-arn-rejected"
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


def _denial(fn):
    """(code, message) of the ClientError from ``fn``; a success raises naming what came back."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request should have been refused, it returned {reply!r}")


def _scoped_policy(queue_arn, source_arn):
    """A send grant to Customer Profiles that holds only for requests on behalf of ``source_arn``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "profile.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": source_arn}},
        }],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dead-letter queue whose send grant is scoped by aws:SourceArn to another domain refuses the
    domain being created; re-scoping the grant to that domain's ARN lets the identical create succeed.
    """
    sqs = ctx.client("sqs")
    profiles = ctx.client("customer-profiles")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cpscope-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    partition = queue_arn.split(":")[1]

    domain = ctx.unique_name("sim2real-xsvc-cpscope-")
    other = ctx.unique_name("sim2real-xsvc-cpother-")
    arn_prefix = f"arn:{partition}:profile:{ctx.region}:{ctx.account}:domains/"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": _scoped_policy(queue_arn, arn_prefix + other)})

    request = {"DomainName": domain, "DefaultExpirationDays": 6, "DeadLetterQueueUrl": url,
               "Tags": {"sim2real": CHECK}}
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))
    code, message = _denial(lambda: profiles.create_domain(**request))
    assert code == "BadRequestException", f"a grant scoped to another domain was refused with {code!r}"
    # The fixed text around the queue URL is graded; the URL itself carries account and run data.
    expected = (
        "Failed to publish test SQS message to your queue: <queue-url>. Please check if the queue "
        "has a policy that enables Amazon Connect Customer Profiles to send messages to it. "
    )
    assert (message or "").replace(url, "<queue-url>", 1) == expected, (
        f"refusal message was {message!r}, expected the text {expected!r}"
    )
    code, message = _denial(lambda: profiles.get_domain(DomainName=domain))
    absent = (code, (message or "").replace(domain, "<domain>", 1))
    assert absent == ("ResourceNotFoundException", "Domain <domain> is not found"), (
        f"after the refusal GetDomain answered {code!r} {message!r}"
    )

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": _scoped_policy(queue_arn, arn_prefix + domain)})
    created = None
    for attempt in range(6):
        # A rewritten queue policy can take a few seconds to govern the service's send.
        try:
            created = profiles.create_domain(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    assert created["DeadLetterQueueUrl"] == url, (
        f"the re-scoped create answered DeadLetterQueueUrl {created.get('DeadLetterQueueUrl')!r}"
    )
    named = profiles.get_domain(DomainName=domain).get("DeadLetterQueueUrl")
    assert named == url, f"GetDomain names {named!r} as the dead-letter queue, not {url!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
