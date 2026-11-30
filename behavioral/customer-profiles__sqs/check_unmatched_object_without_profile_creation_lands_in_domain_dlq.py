"""unmatched-object-without-profile-creation-lands-in-domain-dlq."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unmatched-object-without-profile-creation-lands-in-domain-dlq"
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


def _drain(sqs, url):
    """Receive one batch, delete it from the queue, and return (body, attributes) per message."""
    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, MessageAttributeNames=["All"]
    ).get("Messages", [])
    if got:
        done = sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(got)],
        )
        assert not done.get("Failed"), f"DeleteMessageBatch failed entries: {done['Failed']!r}"
    return [
        (m["Body"], {k: v["StringValue"] for k, v in m.get("MessageAttributes", {}).items()})
        for m in got
    ]


def _queue_depth(sqs, url):
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
    return sum(int(attrs[n]) for n in names)


def _search_account(cp, domain, account_number):
    found = cp.search_profiles(DomainName=domain, KeyName="_account", Values=[account_number])
    return found.get("Items", [])


def _object_refs(cp, domain, object_type, profile_id):
    refs = []
    kwargs = {"DomainName": domain, "ObjectTypeName": object_type, "ProfileId": profile_id}
    while True:
        page = cp.list_profile_objects(**kwargs)
        refs.extend(json.loads(item["Object"])["ref"] for item in page.get("Items", []))
        if not page.get("NextToken"):
            return refs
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
    """An object of a type with AllowProfileCreation off that matches no profile is rejected into
    the domain's dead-letter queue and creates no profile, while its twin matching a profile attaches.
    """
    sqs = ctx.client("sqs")
    cp = ctx.client("customer-profiles")
    tag_value = CHECK

    queue = ctx.unique_name("sim2real-xsvc-cpdlq-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": tag_value})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ProfilesReportsIngestErrors",
                "Effect": "Allow",
                "Principal": {"Service": "profile.amazonaws.com"},
                "Action": "SQS:SendMessage",
                "Resource": arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    domain = ctx.unique_name("sim2real-xsvc-cpdom-").replace(".", "-")
    cp.create_domain(
        DomainName=domain,
        DefaultExpirationDays=1,
        DeadLetterQueueUrl=url,
        Tags={"sim2real": tag_value},
    )
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )
    echoed = cp.get_domain(DomainName=domain).get("DeadLetterQueueUrl")
    assert echoed == url, f"GetDomain reports DeadLetterQueueUrl {echoed!r}, expected the queue URL"

    object_type = "EnrichOnly"
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=object_type,
        Description="enriches existing profiles only",
        AllowProfileCreation=False,
        Fields={
            "acct": {"ContentType": "STRING", "Source": "_source.acct", "Target": "_profile.AccountNumber"},
            "ref": {"ContentType": "STRING", "Source": "_source.ref", "Target": "_profile.Attributes.ref"},
        },
        Keys={
            "_account": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["acct"]}],
            "refKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["ref"]}],
        },
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=object_type),
            "ResourceNotFoundException",
        )
    )

    known_acct = ctx.unique_name("known-")
    stray_acct = ctx.unique_name("stray-")
    profile_id = cp.create_profile(DomainName=domain, AccountNumber=known_acct, FirstName="Jane")["ProfileId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cp.delete_profile(DomainName=domain, ProfileId=profile_id),
            "ResourceNotFoundException",
        )
    )

    deadline = time.monotonic() + 60
    while len(_search_account(cp, domain, known_acct)) != 1:
        assert time.monotonic() < deadline, "the known profile never became searchable by its account number"
        time.sleep(2)

    matched_ref = ctx.unique_name("matched-")
    stray_ref = ctx.unique_name("stray-ref-")
    stray_object = {"acct": stray_acct, "ref": stray_ref}
    sent_at = time.monotonic()
    for obj in ({"acct": known_acct, "ref": matched_ref}, stray_object):
        cp.put_profile_object(DomainName=domain, ObjectTypeName=object_type, Object=json.dumps(obj))

    seen = []
    deadline = sent_at + 240
    while not any(stray_ref in body for body, _ in seen):
        assert time.monotonic() < deadline, (
            f"no dead-letter message naming the unmatched object within 240s; seen {seen!r}"
        )
        seen.extend(_drain(sqs, url))
    latency = time.monotonic() - sent_at
    stray = [(body, attrs) for body, attrs in seen if stray_ref in body]
    want = {"DomainName": domain, "ObjectTypeName": object_type, "Message": "Profile Creation is not allowed"}
    for body, attrs in stray:
        assert json.loads(body) == stray_object, f"dead-letter body {body!r} is not the object sent"
        assert attrs == want, f"dead-letter message attributes {attrs!r}, expected {want!r}"

    deadline = time.monotonic() + 120
    while matched_ref not in _object_refs(cp, domain, object_type, profile_id):
        assert time.monotonic() < deadline, (
            f"the matching object never attached to the known profile; it holds "
            f"{_object_refs(cp, domain, object_type, profile_id)!r}"
        )
        time.sleep(2)

    # The matched object's absence from the queue is held for three times the stray object's
    # measured dead-letter latency on the same queue, then confirmed by the queue's own count.
    hold_until = sent_at + 3 * latency
    while True:
        seen.extend(_drain(sqs, url))
        if time.monotonic() >= hold_until:
            break
    leaked = [body for body, _ in seen if matched_ref in body]
    assert leaked == [], f"the object that matched a profile was also dead-lettered: {leaked!r}"
    deadline = time.monotonic() + 60
    while _queue_depth(sqs, url) != 0:
        assert time.monotonic() < deadline, (
            f"the dead-letter queue still counts {_queue_depth(sqs, url)} messages after every received one was deleted"
        )
        time.sleep(2)
    inferred = _search_account(cp, domain, stray_acct)
    assert inferred == [], f"AllowProfileCreation off, yet a profile exists for the stray key: {inferred!r}"
    attached = _object_refs(cp, domain, object_type, profile_id)
    assert stray_ref not in attached, f"the unmatched object was attached to the known profile: {attached!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
