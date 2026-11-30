"""object-key-matching-two-profiles-attaches-to-neither-and-dead-letters."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-key-matching-two-profiles-attaches-to-neither-and-dead-letters"
GROUP = "dead-letter"
SERVICES = ["customer-profiles", "sqs"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive(sqs, url):
    """One receive whose messages are deleted at once, as (body, attributes) pairs."""
    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, MessageAttributeNames=["All"]
    ).get("Messages", [])
    out = []
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        attrs = {k: v["StringValue"] for k, v in m.get("MessageAttributes", {}).items()}
        out.append((m["Body"], attrs))
    return out


def _pending(sqs, url):
    keys = ("ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible")
    got = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(keys))["Attributes"]
    return int(got[keys[0]]) + int(got[keys[1]])


def _searchable(cp, domain, account):
    return len(cp.search_profiles(DomainName=domain, KeyName="_account", Values=[account]).get("Items", []))


def _tickets(cp, domain, object_type, profile_id):
    found = []
    kwargs = {"DomainName": domain, "ObjectTypeName": object_type, "ProfileId": profile_id}
    while True:
        page = cp.list_profile_objects(**kwargs)
        found.extend(json.loads(item["Object"])["ticket"] for item in page.get("Items", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An object whose only PROFILE key value is shared by two profiles is attached to neither and
    lands in the domain's dead-letter queue, while an object whose key names one profile attaches.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/profile-matching.html
    """
    sqs = ctx.client("sqs")
    cp = ctx.client("customer-profiles")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cpamb-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "profile.amazonaws.com"},
        "Action": "SQS:SendMessage",
        "Resource": queue_arn,
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})}
    )

    domain = ctx.unique_name("sim2real-xsvc-cpamb-").replace(".", "-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, DeadLetterQueueUrl=url, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    object_type = "SupportTicket"
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=object_type,
        Description="tickets keyed by customer account",
        AllowProfileCreation=False,
        Fields={
            "customer": {"ContentType": "STRING", "Source": "_source.customer", "Target": "_profile.AccountNumber"},
            "ticket": {"ContentType": "STRING", "Source": "_source.ticket", "Target": "_profile.Attributes.ticket"},
        },
        Keys={
            "_account": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["customer"]}],
            "ticketKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["ticket"]}],
        },
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=object_type),
            "ResourceNotFoundException",
        )
    )

    shared = ctx.unique_name("shared-")
    single = ctx.unique_name("single-")
    profiles = {}
    for label, account in (("Jane", shared), ("John", shared), ("Mary", single)):
        pid = cp.create_profile(DomainName=domain, AccountNumber=account, FirstName=label)["ProfileId"]
        ctx.on_cleanup(
            _teardown(lambda p=pid: cp.delete_profile(DomainName=domain, ProfileId=p), "ResourceNotFoundException")
        )
        profiles[label] = pid

    deadline = time.monotonic() + 60
    while _searchable(cp, domain, shared) != 2 or _searchable(cp, domain, single) != 1:
        assert time.monotonic() < deadline, "the three profiles never all became searchable by account number"
        time.sleep(2)

    clear_ticket = ctx.unique_name("t-clear-")
    shared_ticket = ctx.unique_name("t-shared-")
    shared_object = {"customer": shared, "ticket": shared_ticket}
    put_at = time.monotonic()
    for obj in ({"customer": single, "ticket": clear_ticket}, shared_object):
        cp.put_profile_object(DomainName=domain, ObjectTypeName=object_type, Object=json.dumps(obj))

    seen = []
    deadline = put_at + 240
    while not any(shared_ticket in body for body, _ in seen):
        assert time.monotonic() < deadline, f"no dead-letter message for the ambiguous object in 240s; saw {seen!r}"
        seen.extend(_receive(sqs, url))
    dead_letter_latency = time.monotonic() - put_at
    for body, attrs in (entry for entry in seen if shared_ticket in entry[0]):
        assert json.loads(body) == shared_object, f"dead-letter body {body!r} is not the ambiguous object"
        want = {"DomainName": domain, "ObjectTypeName": object_type, "Message": "All keys of this object are binding to more than one profiles"}
        assert attrs == want, f"dead-letter attributes {attrs!r}, expected {want!r}"

    deadline = time.monotonic() + 120
    while clear_ticket not in _tickets(cp, domain, object_type, profiles["Mary"]):
        assert time.monotonic() < deadline, "the object naming a single profile never attached to it"
        time.sleep(2)
    for label in ("Jane", "John"):
        held = _tickets(cp, domain, object_type, profiles[label])
        assert held == [], f"profile {label!r} sharing the key value holds objects {held!r}"
    # Absence of the clear object is held for 3x the ambiguous object's measured dead-letter
    # latency on this queue, then the queue's own message count must settle at zero.
    hold_until = put_at + 3 * dead_letter_latency
    seen.extend(_receive(sqs, url))
    while time.monotonic() < hold_until:
        seen.extend(_receive(sqs, url))
    leaked = [body for body, _ in seen if clear_ticket in body]
    assert leaked == [], f"the object that matched one profile was also dead-lettered: {leaked!r}"
    deadline = time.monotonic() + 60
    while _pending(sqs, url) != 0:
        assert time.monotonic() < deadline, "messages remain on the dead-letter queue beyond those received"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
