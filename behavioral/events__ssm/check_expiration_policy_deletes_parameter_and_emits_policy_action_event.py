"""expiration-policy-deletes-parameter-and-emits-policy-action-event."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "expiration-policy-deletes-parameter-and-emits-policy-action-event"
GROUP = "ssm-events"
SERVICES = ["events", "ssm"]

_LEAD_S = 120
_EXPIRY_WAIT_S = 1500
_DELETION_WAIT_S = 300


def _undo(fn, *absent_codes: str):
    """Wrap a delete so only its resource's not-found codes are tolerated."""

    def inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return inner


def _error(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refusal, but the call returned {out!r}")


def _read(ssm, name: str):
    """The parameter's value, or None once Parameter Store reports it not found."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _remaining(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 40.0))


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """An advanced parameter whose Expiration policy lies minutes ahead is readable at first and
    no event is out yet; later it is deleted and a Parameter Store Policy Action event with
    policy-type Expiration is put on the default bus.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-cwe.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    name = "/" + ctx.unique_name("sim2real-xsvc-exp-") + "/value"

    q_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-expq-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=q_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]

    rule = ctx.unique_name("sim2real-xsvc-expr-")
    pattern = {"source": ["aws.ssm"], "detail-type": ["Parameter Store Policy Action"],
               "detail": {"parameter-name": [name]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_undo(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": q_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    added = events.put_targets(Rule=rule, Targets=[{"Id": "expiry-sink", "Arn": q_arn}])
    ctx.on_cleanup(_undo(lambda: events.remove_targets(Rule=rule, Ids=["expiry-sink"]),
                         "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"

    # The Timestamp sits on a whole minute at least the lead ahead, so a policy scan that
    # works to the minute cannot act before the lead has passed.
    earliest = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
    expires = earliest.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    stamp = expires.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ssm.put_parameter(
        Name=name, Value="expires-soon", Type="String", Tier="Advanced",
        Policies=json.dumps([{"Type": "Expiration", "Version": "1.0",
                              "Attributes": {"Timestamp": stamp}}]),
    )
    ctx.on_cleanup(_undo(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    described = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}])["Parameters"]
    assert len(described) == 1, f"DescribeParameters found {len(described)} entries for the name"
    assert described[0]["Tier"] == "Advanced", f"tier read back as {described[0]['Tier']!r}"
    policy_types = [json.loads(p["PolicyText"])["Type"] for p in described[0]["Policies"]]
    assert policy_types == ["Expiration"], f"policies read back as {policy_types!r}"
    assert _read(ssm, name) == "expires-soon", "the parameter is not readable before its expiry"
    early = sqs.receive_message(QueueUrl=q_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    assert not early.get("Messages"), "a Policy Action event arrived before the expiry was due"

    received: list[dict] = []
    deadline = time.monotonic() + _remaining(ctx, _EXPIRY_WAIT_S)
    while not received:
        if time.monotonic() > deadline:
            raise AssertionError("no Parameter Store Policy Action event arrived for the parameter")
        resp = sqs.receive_message(QueueUrl=q_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        received.extend(json.loads(m["Body"]) for m in resp.get("Messages", []))

    for event in received:
        assert event["source"] == "aws.ssm", f"event source was {event['source']!r}"
        assert event["detail-type"] == "Parameter Store Policy Action", (
            f"detail-type was {event['detail-type']!r}")
        assert event["detail"].get("parameter-name") == name, (
            "detail.parameter-name does not name the expiring parameter")
        assert event["detail"].get("policy-type") == "Expiration", (
            f"detail.policy-type was {event['detail'].get('policy-type')!r}")

    gone = time.monotonic() + _remaining(ctx, _DELETION_WAIT_S)
    while _read(ssm, name) is not None:
        if time.monotonic() > gone:
            raise AssertionError("the parameter is still readable after its Expiration event")
        time.sleep(2)
    refused = _error(lambda: ssm.label_parameter_version(Name=name, Labels=["after-expiry"]))
    code = refused.response["Error"]["Code"]
    message = refused.response["Error"].get("Message", "")
    assert code == "ParameterNotFound", f"labelling the expired parameter gave code {code!r}"
    assert message.startswith("Parameter ") and message.endswith(" not found."), (
        f"labelling the expired parameter gave message {message!r}"
    )
    assert name in message, "the not-found message does not name the expired parameter"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
