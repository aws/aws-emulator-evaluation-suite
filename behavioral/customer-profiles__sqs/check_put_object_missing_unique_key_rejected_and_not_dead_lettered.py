"""put-object-missing-unique-key-rejected-and-not-dead-lettered."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-missing-unique-key-rejected-and-not-dead-lettered"
GROUP = "dead-letter"
SERVICES = ["customer-profiles", "sqs"]

_TICKETS = "ServiceTicket"
_NO_CREATE = "TicketNoteOnly"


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
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _take(sqs, url):
    """One receive from the dead-letter queue: (parsed body, attribute strings) per message, deleted."""
    msgs = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, MessageAttributeNames=["All"]
    ).get("Messages", [])
    out = []
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        attrs = {k: v.get("StringValue") for k, v in m.get("MessageAttributes", {}).items()}
        out.append((json.loads(m["Body"]), attrs))
    return out


def _profiles_for(cp, domain, owner):
    return cp.search_profiles(DomainName=domain, KeyName="_account", Values=[owner]).get("Items", [])


def _tickets(cp, domain, profile_id):
    """Ticket ids of every ticket object attached to the profile, across pages."""
    ids, kw = [], {"DomainName": domain, "ObjectTypeName": _TICKETS, "ProfileId": profile_id}
    while True:
        page = cp.list_profile_objects(**kw)
        ids += [json.loads(o["Object"])["ticket"] for o in page.get("Items", [])]
        if not page.get("NextToken"):
            return ids
        kw["NextToken"] = page["NextToken"]


def _until(probe, what, budget_s=180):
    """Polls ``probe`` until it returns something truthy and returns it; raises naming ``what``."""
    end = time.monotonic() + budget_s
    while not (got := probe()):
        assert time.monotonic() < end, f"{what} within {budget_s}s"
        time.sleep(2)
    return got


def _object_type(cp, domain, name, allow_create):
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=name,
        Description="support tickets keyed by ticket number",
        AllowProfileCreation=allow_create,
        Fields={
            "owner": {"ContentType": "STRING", "Source": "_source.owner", "Target": "_profile.AccountNumber"},
            "ticket": {"ContentType": "STRING", "Source": "_source.ticket", "Target": "_profile.Attributes.ticket"},
        },
        Keys={
            "_account": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["owner"]}],
            "ticketKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["ticket"]}],
        },
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PutProfileObject refuses an object lacking the field its UNIQUE key reads, and the refused object
    is not also written to the domain's dead-letter queue, which still receives an unmatched object.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/enable-customer-profiles.html
    """
    sqs = ctx.client("sqs")
    cp = ctx.client("customer-profiles")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cpdl-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "profile.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": qarn,
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})}
    )

    domain = ctx.unique_name("sim2real-xsvc-cpkey-").replace(".", "-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=2, DeadLetterQueueUrl=url, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))
    # Naming the queue sends it one empty test message; it is consumed before anything is ingested.
    first = []
    _until(lambda: first.extend(_take(sqs, url)) or first, "the domain's test message never reached the queue")
    assert [body for body, _ in first] == [{}], f"the queue first received {first!r}, expected one '{{}}' message"
    _object_type(cp, domain, _TICKETS, True)
    _object_type(cp, domain, _NO_CREATE, False)

    # Positive control: the same type ingests an object that carries both keys.
    good_owner, bad_owner = ctx.unique_name("acct-ok-"), ctx.unique_name("acct-nokey-")
    good = {"owner": good_owner, "ticket": ctx.unique_name("T-"), "summary": "headset crackles"}
    cp.put_profile_object(DomainName=domain, ObjectTypeName=_TICKETS, Object=json.dumps(good))

    keyless = {"owner": bad_owner, "summary": "screen flickers"}
    got = _refusal(
        lambda: cp.put_profile_object(DomainName=domain, ObjectTypeName=_TICKETS, Object=json.dumps(keyless))
    )
    want = ("BadRequestException", "The UNIQUE key or PROFILE key does not exist in the profile object")
    assert got == want, f"PutProfileObject of the keyless object answered {got!r}, expected {want!r}"

    # Barrier: an object of the no-create type that matches no profile is dead-lettered on the same
    # queue; the refused object is then held absent for three times that delivery's latency.
    stray = {"owner": ctx.unique_name("acct-stray-"), "ticket": ctx.unique_name("T-"), "summary": "no such owner"}
    sent = time.monotonic()
    cp.put_profile_object(DomainName=domain, ObjectTypeName=_NO_CREATE, Object=json.dumps(stray))
    seen = []
    _until(
        lambda: seen.extend(_take(sqs, url)) or any(body == stray for body, _ in seen),
        "the unmatched object was never dead-lettered",
        budget_s=240,
    )
    hold = time.monotonic() + max(10.0, 3 * (time.monotonic() - sent))
    while time.monotonic() < hold:
        seen.extend(_take(sqs, url))
    letters = [(body, attrs) for body, attrs in seen if body != stray]
    assert letters == [], f"{len(letters)} dead-letter message(s) besides the unmatched object: {letters!r}"
    assert _profiles_for(cp, domain, bad_owner) == [], "the refused object created a profile for its owner"

    good_profile = _until(lambda: _profiles_for(cp, domain, good_owner), "the control object made no profile")
    attached = _tickets(cp, domain, good_profile[0]["ProfileId"])
    assert attached == [good["ticket"]], f"the control profile holds tickets {attached!r}, expected {[good['ticket']]!r}"

    # The refused object with its ticket field added is accepted and attaches.
    fixed = dict(keyless, ticket=ctx.unique_name("T-"))
    cp.put_profile_object(DomainName=domain, ObjectTypeName=_TICKETS, Object=json.dumps(fixed))
    fixed_profile = _until(lambda: _profiles_for(cp, domain, bad_owner), "the corrected object made no profile")
    held = _tickets(cp, domain, fixed_profile[0]["ProfileId"])
    assert held == [fixed["ticket"]], f"the corrected profile holds tickets {held!r}, expected {[fixed['ticket']]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
