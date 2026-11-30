"""domain-dead-letter-queue-without-send-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-dead-letter-queue-without-send-grant-rejected"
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _first_body(sqs, url, budget_s):
    """The first message body on ``url`` within ``budget_s``, or None."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() <= deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5)
        for message in got.get("Messages", []):
            return message["Body"]
    return None


def _grant(arn, account):
    """A queue policy letting Customer Profiles in ``account`` send to the queue ``arn``."""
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


def _create_once_granted(profiles, request):
    """CreateDomain, retried with backoff while a just-written queue policy takes effect."""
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
    """CreateDomain refuses a dead-letter queue whose policy does not let Customer Profiles send
    to it, creates no domain and publishes nothing there, while a granted twin queue gets its test
    message; once the queue grants the send, the identical request is accepted.
    """
    sqs = ctx.client("sqs")
    profiles = ctx.client("customer-profiles")

    queue = ctx.unique_name("sim2real-xsvc-cpnogrant-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    twin_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cptwin-"),
                                tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=twin_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    twin_arn = sqs.get_queue_attributes(
        QueueUrl=twin_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=twin_url, Attributes={"Policy": _grant(twin_arn, ctx.account)})

    domain = ctx.unique_name("sim2real-xsvc-cpnogrant-")
    request = {
        "DomainName": domain,
        "DefaultExpirationDays": 2,
        "DeadLetterQueueUrl": url,
        "Tags": {"sim2real": CHECK},
    }
    # Registered before the attempt: a target that wrongly accepts leaves a domain behind.
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))
    twin_domain = ctx.unique_name("sim2real-xsvc-cptwin-")
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=twin_domain),
                             "ResourceNotFoundException"))

    # The granted twin and the refused request go out back to back, so the twin's measured
    # delivery latency bounds how long a late publish to the refused queue could take.
    _create_once_granted(profiles, {**request, "DomainName": twin_domain, "DeadLetterQueueUrl": twin_url})
    twin_sent = time.monotonic()
    code, message = _refusal(lambda: profiles.create_domain(**request))
    refused_at = time.monotonic()
    assert code == "BadRequestException", f"a queue with no send grant was refused with {code!r}"
    # The fixed text around the queue URL is graded; the URL itself carries account and run data.
    expected = (
        "Failed to publish test SQS message to your queue: <queue-url>. Please check if the queue "
        "has a policy that enables Amazon Connect Customer Profiles to send messages to it. "
    )
    assert (message or "").replace(url, "<queue-url>", 1) == expected, (
        f"refusal message was {message!r}, expected the text {expected!r}"
    )

    twin_body = _first_body(sqs, twin_url, 60)
    latency = time.monotonic() - twin_sent
    assert twin_body == "{}", f"the granted twin queue received {twin_body!r}, expected '{{}}'"

    code, message = _refusal(lambda: profiles.get_domain(DomainName=domain))
    absent = (code, (message or "").replace(domain, "<domain>", 1))
    assert absent == ("ResourceNotFoundException", "Domain <domain> is not found"), (
        f"after the refusal GetDomain answered {code!r} {message!r}, not that the domain is absent"
    )
    # Absence held for three times the twin's delivery latency (at least 15 s) past the refusal.
    hold_until = refused_at + max(3 * latency, 15)
    while time.monotonic() < hold_until:
        wait = max(1, min(20, int(hold_until - time.monotonic()) + 1))
        leaked = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait)
        assert leaked.get("Messages", []) == [], (
            f"the refused queue received {len(leaked.get('Messages', []))} message(s)"
        )
    counts = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert counts == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the refused queue reports message counts {counts!r}"
    )

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": _grant(arn, ctx.account)})
    created = _create_once_granted(profiles, request)
    assert created["DeadLetterQueueUrl"] == url, (
        f"the granted queue was accepted with DeadLetterQueueUrl {created.get('DeadLetterQueueUrl')!r}"
    )
    body = _first_body(sqs, url, 60)
    assert body == "{}", f"once granted, the queue received {body!r}, expected the '{{}}' test message"
    read = profiles.get_domain(DomainName=domain)
    assert read["DeadLetterQueueUrl"] == url, (
        f"GetDomain reports DeadLetterQueueUrl {read.get('DeadLetterQueueUrl')!r}, not {url!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
