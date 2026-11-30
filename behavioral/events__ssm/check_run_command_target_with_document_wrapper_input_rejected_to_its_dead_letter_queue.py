"""run-command-target-with-document-wrapper-input-rejected-to-its-dead-letter-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-command-target-with-document-wrapper-input-rejected-to-its-dead-letter-queue"
GROUP = "run-command-target"
SERVICES = ["events", "ssm"]

_DOCUMENT = json.dumps({
    "schemaVersion": "2.2",
    "description": "Prints a marker.",
    "parameters": {"marker": {"type": "String", "default": "none"}},
    "mainSteps": [{"action": "aws:runShellScript", "name": "show",
                   "inputs": {"runCommand": ["echo {{ marker }}"]}}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bound(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _sent_commands(ssm, doc_arn: str) -> list[dict]:
    out = []
    for page in ssm.get_paginator("list_commands").paginate(
            Filters=[{"key": "DocumentName", "value": doc_arn}]):
        out.extend(page["Commands"])
    return out


def _dead_letters(sqs, url: str) -> list[tuple[dict, str, str]]:
    """(body, ERROR_CODE, ERROR_MESSAGE) of each dead-lettered delivery, removed as read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                              MessageAttributeNames=["All"])
    out = []
    for m in got.get("Messages", []):
        attrs = m.get("MessageAttributes", {})
        out.append((json.loads(m["Body"]),
                    attrs.get("ERROR_CODE", {}).get("StringValue"),
                    attrs.get("ERROR_MESSAGE", {}).get("StringValue")))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A Run Command target whose Input wraps DocumentName, DocumentVersion and Parameters is
    not invoked: the event lands in its dead-letter queue as INVALID_JSON and sends no command,
    while a twin target with a flat parameter map on the same rule sends one.
    """
    events = ctx.client("events")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    doc = ctx.unique_name("sim2real-xsvc-wrapdoc-")
    ssm.create_document(Name=doc, Content=_DOCUMENT, DocumentType="Command",
                        DocumentFormat="JSON", Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    doc_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{doc}"

    role = ctx.unique_name("sim2real-xsvc-wraprole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="run", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:SendCommand",
            "Resource": [doc_arn, f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/*"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="run"),
                             "NoSuchEntity"))

    source = f"custom.dispatch.{doc}"
    rule = ctx.unique_name("sim2real-xsvc-wraprule-")
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps({"source": [source]}),
                               Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))

    dlq = ctx.unique_name("sim2real-xsvc-wrapdlq-")
    dlq_url = sqs.create_queue(QueueName=dlq, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": dlq_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})

    # Only the wrapped target has a dead-letter queue, so every dead letter is its own.
    wrapped_input = {"DocumentName": doc, "DocumentVersion": "1",
                     "Parameters": {"marker": ["wrapped"]}}
    selector = {"RunCommandTargets": [{"Key": "tag:sim2real-run", "Values": [doc]}]}
    # The twin sends the event's own nonce as its marker, so each of its commands names its event.
    added = events.put_targets(Rule=rule, Targets=[
        {"Id": "flat", "Arn": doc_arn, "RoleArn": role_arn, "RunCommandParameters": selector,
         "InputTransformer": {"InputPathsMap": {"nonce": "$.detail.nonce"},
                              "InputTemplate": '{"marker": ["<nonce>"]}'}},
        {"Id": "wrapped", "Arn": doc_arn, "RoleArn": role_arn, "RunCommandParameters": selector,
         "Input": json.dumps(wrapped_input),
         "RetryPolicy": {"MaximumRetryAttempts": 0}, "DeadLetterConfig": {"Arn": dlq_arn}},
    ])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["flat", "wrapped"]),
                             "ResourceNotFoundException"))

    def dispatch(nonce: str) -> None:
        sent = events.put_events(Entries=[{"Source": source, "DetailType": "dispatch",
                                           "Detail": json.dumps({"nonce": nonce})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"

    def markers() -> list[str]:
        return [c.get("Parameters", {}).get("marker", ["<none>"])[0]
                for c in _sent_commands(ssm, doc_arn)]

    # Both targets are in effect once the twin has sent a command and the wrapped one dead-lettered.
    warm_letters = 0
    deadline = time.monotonic() + _bound(ctx, 240)
    polls = 0
    while True:
        if polls % 5 == 0 and polls < 50:
            dispatch(f"warm{polls}")
        polls += 1
        warm_letters += len(_dead_letters(sqs, dlq_url))
        if warm_letters and any(m.startswith("warm") for m in markers()):
            break
        assert time.monotonic() < deadline, (
            f"wiring not in effect: {warm_letters} dead letter(s), twin commands {markers()!r}")

    # The warm-up deliveries have settled once three reads in a row add no command and no letter.
    seen, still = len(markers()), 0
    deadline = time.monotonic() + _bound(ctx, 120)
    while still < 3:
        time.sleep(2)
        late, now = len(_dead_letters(sqs, dlq_url)), len(markers())
        still = still + 1 if not late and now == seen else 0
        seen = now
        assert time.monotonic() < deadline, "the warm-up deliveries never settled"

    # The graded event, then a later one whose twin command bounds the graded event's window.
    letters: list[tuple[dict, str, str]] = []
    deadline = time.monotonic() + _bound(ctx, 180)
    for nonce in ("graded", "later"):
        dispatch(nonce)
        while True:
            letters.extend(_dead_letters(sqs, dlq_url))
            if nonce in markers():
                break
            assert time.monotonic() < deadline, f"the twin sent no command for the {nonce} event"
    while len(letters) < 2:
        letters.extend(_dead_letters(sqs, dlq_url))
        assert time.monotonic() < deadline, (
            f"{len(letters)} dead letter(s) after the settled warm-up, expected one per event (2)")

    for body, code, message in letters:
        assert (code, message) == ("INVALID_JSON", "Invalid input for target."), (
            f"the wrapped target's dead letter carries {(code, message)!r}")
        assert body == wrapped_input, f"the dead letter's body is {body!r}, not the target's Input"
    stray = sorted({m for m in markers()
                    if not m.startswith("warm") and m not in ("graded", "later")})
    assert stray == [], f"commands were sent with markers {stray!r}, expected only the twin's"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
