"""domain-dead-letter-queue-gets-test-message-and-reads-back."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-dead-letter-queue-gets-test-message-and-reads-back"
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


def _bodies(sqs, url, budget_s):
    """Message bodies on ``url``, long-polling until one arrives or ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        bodies = [m["Body"] for m in got.get("Messages", [])]
        if bodies or time.monotonic() > deadline:
            return bodies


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


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A domain created with a dead-letter queue its policy lets Customer Profiles write to puts a
    test message on that queue, and GetDomain reports the same queue URL.
    """
    sqs = ctx.client("sqs")
    profiles = ctx.client("customer-profiles")

    queue = ctx.unique_name("sim2real-xsvc-cpdlq-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ProfilesWritesErrors",
            "Effect": "Allow",
            "Principal": {"Service": "profile.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})

    assert _bodies(sqs, url, 0) == [], "the new queue held a message before any domain named it"

    domain = ctx.unique_name("sim2real-xsvc-cpdom-")
    created = _create_domain_granted(
        profiles,
        DomainName=domain, DefaultExpirationDays=3, DeadLetterQueueUrl=url,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=domain),
                             "ResourceNotFoundException"))
    assert created["DeadLetterQueueUrl"] == url, (
        f"CreateDomain answered DeadLetterQueueUrl {created.get('DeadLetterQueueUrl')!r}, not {url!r}"
    )

    bodies = _bodies(sqs, url, 60)
    assert bodies == ["{}"], f"the dead-letter queue received {bodies!r}, expected one '{{}}' test message"

    read = profiles.get_domain(DomainName=domain)
    assert read["DeadLetterQueueUrl"] == url, (
        f"GetDomain reports DeadLetterQueueUrl {read.get('DeadLetterQueueUrl')!r}, not {url!r}"
    )
    assert read["DefaultExpirationDays"] == 3, (
        f"GetDomain reports DefaultExpirationDays {read['DefaultExpirationDays']!r}, expected 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
