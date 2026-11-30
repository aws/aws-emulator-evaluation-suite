"""expiration-notification-in-minutes-is-rejected-and-emits-no-change-event."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "expiration-notification-in-minutes-is-rejected-and-emits-no-change-event"
GROUP = "parameter-policies"
SERVICES = ["events", "ssm"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _policies(expires: datetime, unit: str) -> str:
    stamp = expires.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return json.dumps([
        {"Type": "Expiration", "Version": "1.0", "Attributes": {"Timestamp": stamp}},
        {"Type": "ExpirationNotification", "Version": "1.0",
         "Attributes": {"Before": "1", "Unit": unit}},
    ])


def _drain_into(sqs, url: str, log: dict[str, list[dict]]) -> None:
    """Move the Parameter Store Change events now on the queue into ``log``, by parameter name."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in resp.get("Messages", []):
        body = json.loads(msg["Body"])
        log.setdefault(body.get("detail", {}).get("name", ""), []).append(body)
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _next_event(sqs, url: str, log: dict[str, list[dict]], name: str,
                budget_s: float) -> tuple[float, dict] | None:
    """``(seconds, event)`` for the next event for ``name`` that reaches ``log``; None after ``budget_s``."""
    start, before = time.monotonic(), len(log.get(name, []))
    while time.monotonic() - start <= budget_s:
        _drain_into(sqs, url, log)
        if len(log.get(name, [])) > before:
            return time.monotonic() - start, log[name][before]
    return None


def _wait_for(sqs, url: str, log: dict[str, list[dict]], name: str,
              budget_s: float) -> tuple[float, dict]:
    """``(seconds, event)`` for the next event for ``name``; raises when none arrives in ``budget_s``."""
    got = _next_event(sqs, url, log, name, budget_s)
    assert got is not None, f"no Parameter Store Change event for {name!r} in {budget_s:.0f}s"
    return got


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ExpirationNotification accepts a lead time in Days or Hours only: a Minutes unit is refused,
    stores nothing and puts no Parameter Store Change event on the bus; Hours on the same call does.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    base = ctx.unique_name("sim2real-xsvc-unit-")
    refused = f"/{base}/minutes"
    control = f"/{base}/hours"

    pattern = {"source": ["aws.ssm"], "detail-type": ["Parameter Store Change"],
               "detail": {"name": [refused, control]}}
    rule_arn = events.put_rule(Name=base, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=base), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=base, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    events.put_targets(Rule=base, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=base, Ids=["q"]),
                             "ResourceNotFoundException"))

    expires = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=3)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=refused), "ParameterNotFound"))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=control), "ParameterNotFound"))

    def put(name: str, unit: str):
        return ssm.put_parameter(Name=name, Value="unit", Type="String", Tier="Advanced",
                                 Policies=_policies(expires, unit))

    # A new rule target can miss events for a short while; the control's own writes warm it up.
    log: dict[str, list[dict]] = {}
    warm = None
    for attempt in range(8):
        ssm.put_parameter(Name=control, Value=f"warm-{attempt}", Type="String", Tier="Advanced",
                          Overwrite=True, Policies=_policies(expires, "Hours"))
        warm = _next_event(sqs, url, log, control, 20.0)
        if warm is not None or (ctx.time_left() or 600.0) < 240.0:
            break
    assert warm is not None, "the rule never delivered a change event for the control parameter"

    code, message = _refusal(lambda: put(refused, "Minutes"))
    assert code == "InvalidPolicyAttributeException", f"a Minutes lead time was refused with {code!r}"
    assert message == "Supported time units: DAYS HOURS", f"refusal message was {message!r}"
    gone, _ = _refusal(lambda: ssm.get_parameter(Name=refused))
    assert gone == "ParameterNotFound", f"reading the refused parameter gave {gone!r}"

    # The legal neighbour, sent after the refusal: its event is the barrier for the refused one.
    ssm.put_parameter(Name=control, Value="barrier", Type="String", Tier="Advanced",
                      Overwrite=True, Policies=_policies(expires, "Hours"))
    budget = max(30.0, min(180.0, (ctx.time_left() or 240.0) / 3))
    latency, barrier = _wait_for(sqs, url, log, control, budget)
    assert (barrier["detail"]["operation"], barrier["detail"]["type"]) == ("Update", "String"), (
        f"the control's change event detail was {barrier['detail']!r}"
    )

    window = max(10.0, 3 * latency)
    until = time.monotonic() + window
    while time.monotonic() < until:
        _drain_into(sqs, url, log)
    stray = log.get(refused, [])
    assert stray == [], f"{len(stray)} change event(s) arrived for the refused parameter: {stray!r}"

    # Restore the one broken input: the identical call with Hours succeeds and is announced.
    put(refused, "Hours")
    _, restored = _wait_for(sqs, url, log, refused, budget)
    assert restored["detail"]["operation"] == "Create", f"restored event: {restored['detail']!r}"
    stored = ssm.describe_parameters(ParameterFilters=[{"Key": "Name", "Values": [refused]}])
    units = [json.loads(p["PolicyText"]).get("Attributes", {}).get("Unit")
             for d in stored["Parameters"] for p in d["Policies"]
             if p["PolicyType"] == "ExpirationNotification"]
    assert units == ["Hours"], f"the stored notification units were {units!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
