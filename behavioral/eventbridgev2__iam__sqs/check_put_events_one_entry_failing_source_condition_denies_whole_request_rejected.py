"""put-events-one-entry-failing-source-condition-denies-whole-request-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-one-entry-failing-source-condition-denies-whole-request-rejected"
GROUP = "publish-authorization"
SERVICES = ["eventbridgev2", "iam", "sqs"]

_READY_S = 90.0
_ARRIVAL_S = 180.0
_RESEND_EVERY_S = 15.0


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted publish fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"PutEvents was accepted: {answer.get('Entries')!r}")


def _until_allowed(call):
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            # a role policy written moments ago is not yet in effect
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _bus(ctx, ebv2) -> str:
    arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-xsvc-pubbus-"),
                                ClientToken=ctx.unique_name("sim2real-btok-"),
                                Tags={"sim2real": CHECK})["EventBusArn"]
    ctx.on_cleanup(lambda a=arn: _delete_bus(ebv2, a))
    end = time.monotonic() + _READY_S
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return arn
        if time.monotonic() > end:
            raise AssertionError(f"bus never reached ACTIVE, last {state!r}")
        time.sleep(2)


def _delete_bus(ebv2, arn: str) -> None:
    for attempt in range(10):
        try:
            ebv2.delete_event_bus(EventBusArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ResourceInUseException", "InvalidStateException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _delete_subscriber(ebv2, arn: str) -> None:
    _teardown(lambda: ebv2.delete_subscriber(SubscriberArn=arn), "ResourceNotFoundException")()
    end = time.monotonic() + _READY_S
    while True:
        try:
            ebv2.describe_subscriber(SubscriberArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("subscriber still described after its delete")
        time.sleep(2)


def _role(ctx, iam, tag: str, trusted: dict, document: dict) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{tag}-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": trusted, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="allow", PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="allow"), "NoSuchEntity"))
    return arn


def _producer(ctx, sts, role_arn: str):
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-producer",
                                    DurationSeconds=900)["Credentials"]
            break
        except ClientError as exc:
            # a role created moments ago is not yet assumable
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    return ctx.client("eventbridgev2", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _drain(sqs, url: str) -> set[str]:
    """Markers of every event read from the queue in one short poll; each read is deleted."""
    seen = set()
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        detail = json.loads(msg["Body"]).get("detail")
        if isinstance(detail, dict) and "marker" in detail:
            seen.add(detail["marker"])
    return seen


def _entry(source: str, marker: str) -> dict:
    return {"Source": source, "DetailType": "sim2real-publish-grant",
            "Detail": json.dumps({"marker": marker})}


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutEvents authorizes every entry: one entry whose source fails the grant's events:source
    condition denies the whole request, so its granted entries never reach the subscriber either.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-access-actions.html
    """
    ebv2 = ctx.client("eventbridgev2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    sqs = ctx.client("sqs")

    bus_arn = _bus(ctx, ebv2)
    partition = bus_arn.split(":")[1]
    root = {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-pubq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    delivery = _role(ctx, iam, "pubdlv", {"Service": "events.amazonaws.com"}, {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]})

    granted = ctx.unique_name("sim2real.granted.")
    other = ctx.unique_name("sim2real.other.")

    def publish_grant(sources: list[str]) -> dict:
        return {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn,
            "Condition": {"StringEquals": {"events:source": sources}}}]}

    narrow = _producer(ctx, sts, _role(ctx, iam, "pubone", root, publish_grant([granted])))
    wide = _producer(ctx, sts, _role(ctx, iam, "puball", root, publish_grant([granted, other])))

    sub_arn = ebv2.create_subscriber(
        Name=ctx.unique_name("sim2real-xsvc-pubsub-"), EventBusArn=bus_arn,
        ClientToken=ctx.unique_name("sim2real-stok-"),
        InvokeConfiguration={"RoleArn": delivery, "TargetArn": queue_arn, "SqsParameters": {}},
    )["SubscriberArn"]
    ctx.on_cleanup(lambda a=sub_arn: _delete_subscriber(ebv2, a))

    # Positive control: a request whose only entry carries the granted source is delivered.
    control = ctx.unique_name("ctl-")
    started = time.monotonic()
    arrived: set[str] = set()
    next_send = 0.0
    while control not in arrived:
        if time.monotonic() > started + _ARRIVAL_S:
            raise AssertionError(f"the granted control event never reached the queue: {arrived!r}")
        if time.monotonic() >= next_send:
            put = _until_allowed(lambda: narrow.put_events(
                EventBusArn=bus_arn, Entries=[_entry(granted, control)]))
            assert put["FailedEntryCount"] == 0, f"control entry failed: {put['Entries']!r}"
            next_send = time.monotonic() + _RESEND_EVERY_S
        arrived |= _drain(sqs, url)
    latency = time.monotonic() - started

    # One entry outside the condition denies the request, its granted entry included.
    kept, odd = ctx.unique_name("keep-"), ctx.unique_name("odd-")
    batch = [_entry(granted, kept), _entry(other, odd)]
    got = _refused(lambda: narrow.put_events(EventBusArn=bus_arn, Entries=batch))
    assert got == ("AccessDeniedException", "Access denied."), (
        f"PutEvents with one ungranted entry: got {got!r}"
    )

    window = max(10.0, 3 * latency)
    end = time.monotonic() + window
    leaked: set[str] = set()
    while time.monotonic() < end:
        leaked |= _drain(sqs, url) & {kept, odd}
    assert leaked == set(), f"entries of the denied request were delivered: {sorted(leaked)!r}"

    # A twin whose grant names both sources is allowed the identical request; both arrive.
    put = _until_allowed(lambda: wide.put_events(EventBusArn=bus_arn, Entries=batch))
    assert put["FailedEntryCount"] == 0, f"granted batch reported failures: {put['Entries']!r}"
    delivered: set[str] = set()
    end = time.monotonic() + _ARRIVAL_S
    while not {kept, odd} <= delivered:
        if time.monotonic() > end:
            raise AssertionError(f"granted batch delivered only {sorted(delivered)!r}")
        delivered |= _drain(sqs, url)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
