"""update-domain-to-ungranted-queue-rejected-keeps-prior-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-domain-to-ungranted-queue-rejected-keeps-prior-queue"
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


def _refused(fn):
    """(code, message) ``fn`` is refused with; raises when ``fn`` succeeds."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _send_grant(arn, account):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "profile.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _queue(ctx, sqs, prefix):
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _wait_body(sqs, url, budget_s):
    """The first message body to arrive on ``url`` within ``budget_s``, else None."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() <= deadline:
        for message in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5
        ).get("Messages", []):
            return message["Body"]
    return None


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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateDomain refuses to move the dead-letter queue to one Customer Profiles may not send to
    and keeps the prior queue; once granted, the move succeeds and an empty string clears it.
    """
    sqs = ctx.client("sqs")
    profiles = ctx.client("customer-profiles")

    first_url, first_arn = _queue(ctx, sqs, "sim2real-xsvc-cpfirst-")
    sqs.set_queue_attributes(QueueUrl=first_url, Attributes={"Policy": _send_grant(first_arn, ctx.account)})
    second_url, second_arn = _queue(ctx, sqs, "sim2real-xsvc-cpsecond-")

    domain = ctx.unique_name("sim2real-xsvc-cpmove-")
    _create_domain_granted(profiles, DomainName=domain, DefaultExpirationDays=5,
                           DeadLetterQueueUrl=first_url, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))
    before = profiles.get_domain(DomainName=domain)
    assert before["DeadLetterQueueUrl"] == first_url, (
        f"the new domain reports DeadLetterQueueUrl {before.get('DeadLetterQueueUrl')!r}"
    )

    code, message = _refused(
        lambda: profiles.update_domain(DomainName=domain, DeadLetterQueueUrl=second_url)
    )
    assert code == "BadRequestException", f"moving to an ungranted queue was refused with {code!r}"
    # The fixed text around the queue URL is graded; the URL itself carries account and run data.
    expected = (
        "Failed to publish test SQS message to your queue: <queue-url>. Please check if the queue "
        "has a policy that enables Amazon Connect Customer Profiles to send messages to it. "
    )
    assert (message or "").replace(second_url, "<queue-url>", 1) == expected, (
        f"refusal message was {message!r}, expected the text {expected!r}"
    )
    kept = profiles.get_domain(DomainName=domain)
    assert kept["DeadLetterQueueUrl"] == first_url, (
        f"after the refused update the domain names {kept.get('DeadLetterQueueUrl')!r}, "
        f"expected the prior queue {first_url!r}"
    )

    sqs.set_queue_attributes(QueueUrl=second_url, Attributes={"Policy": _send_grant(second_arn, ctx.account)})
    moved = None
    for attempt in range(6):
        # The queue policy just written may take a few seconds to govern the service's send.
        try:
            moved = profiles.update_domain(DomainName=domain, DeadLetterQueueUrl=second_url)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    assert moved["DeadLetterQueueUrl"] == second_url, (
        f"the granted move answered DeadLetterQueueUrl {moved.get('DeadLetterQueueUrl')!r}"
    )
    body = _wait_body(sqs, second_url, 60)
    assert body == "{}", f"the newly named queue received {body!r}, expected the '{{}}' test message"
    after = profiles.get_domain(DomainName=domain)
    assert after["DeadLetterQueueUrl"] == second_url, (
        f"GetDomain names {after.get('DeadLetterQueueUrl')!r} after the move, not {second_url!r}"
    )

    profiles.update_domain(DomainName=domain, DeadLetterQueueUrl="")
    cleared = profiles.get_domain(DomainName=domain)
    assert "DeadLetterQueueUrl" not in cleared, (
        f"an empty DeadLetterQueueUrl left {cleared.get('DeadLetterQueueUrl')!r} on the domain"
    )
    assert cleared["DefaultExpirationDays"] == 5, (
        f"clearing the queue changed DefaultExpirationDays to {cleared['DefaultExpirationDays']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
