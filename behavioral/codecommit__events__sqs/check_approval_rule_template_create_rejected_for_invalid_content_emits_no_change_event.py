"""approval-rule-template-create-rejected-for-invalid-content-emits-no-change-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-rule-template-create-rejected-for-invalid-content-emits-no-change-event"
GROUP = "eventing"
SERVICES = ["codecommit", "events", "sqs"]

_DETAIL_TYPE = "CodeCommit Approval Rule Template Change"
_CREATED = "approvalRuleTemplateCreated"
# Delivery is best effort, so arrival waits are bounded; absence is held against the control.
_ARRIVAL_S = 60.0
_RESENDS = 3
# A custom source on the same rule: its delivery shows the rule matches before the refusal.
_SELF_SOURCE = "com.example.template-audit"
_VALID = json.dumps(
    {
        "Version": "2018-11-08",
        "DestinationReferences": ["refs/heads/main"],
        "Statements": [{"Type": "Approvers", "NumberOfApprovalsNeeded": 1}],
    }
)
# Well-formed JSON that is not a rule document: the Version this content language requires is absent.
_INVALID = json.dumps({"Statements": "one approver please"})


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
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _matching_now(ctx, events, sqs, url: str, marker: str, tries: int = 18) -> bool:
    """Put custom events the rule also matches until one reaches the queue: the rule is live."""
    cap_s = 180.0
    timeout_s = _budget_s(ctx, cap_s, 120)
    deadline = time.monotonic() + timeout_s
    for _ in range(tries):
        if time.monotonic() > deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    "the rule delivered none of its custom events: "
                    "the run budget ended first; not graded"
                )
            return False
        sent = events.put_events(
            Entries=[
                {
                    "Source": _SELF_SOURCE,
                    "DetailType": _DETAIL_TYPE,
                    "Detail": json.dumps({"approvalRuleTemplateName": marker}),
                }
            ]
        )
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the liveness event: {sent!r}"
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if json.loads(msg["Body"]).get("source") == _SELF_SOURCE:
                return True
    return False


def _created_names(sqs, url: str) -> tuple[list[str], int]:
    """Created-event template names in one receive, and how many messages it read and deleted."""
    names = []
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    messages = got.get("Messages", [])
    for msg in messages:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        detail = json.loads(msg["Body"]).get("detail", {})
        if detail.get("event") == _CREATED:
            names.append(detail.get("approvalRuleTemplateName"))
    return names, len(messages)


def _arrival(
    ctx, sqs, url: str, name: str, budget: float, seen: list, refused=None
) -> float | None:
    """Seconds until a created event for ``name`` arrives, else None; all names go to ``seen``."""
    start = time.monotonic()
    timeout_s = _budget_s(ctx, budget, 60)
    stop = start + timeout_s
    while time.monotonic() < stop:
        names, _ = _created_names(sqs, url)
        seen.extend(names)
        if name in names:
            return time.monotonic() - start
    if timeout_s < budget:
        assert refused is None or refused not in seen, (
            "a created event arrived for the refused template"
        )
        raise TimeoutError(f"no created event for {name}: the run budget ended first; not graded")
    return None


def _drain(ctx, sqs, url: str, seen: list, refused=None) -> None:
    """Receive until one receive returns nothing, adding every created-event name to ``seen``."""
    cap_s = 600.0
    timeout_s = _budget_s(ctx, cap_s, 60)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        names, count = _created_names(sqs, url)
        seen.extend(names)
        if count == 0:
            return
    if timeout_s < cap_s:
        assert refused is None or refused not in seen, (
            "a created event arrived for the refused template"
        )
        raise TimeoutError("the queue did not drain: the run budget ended first; not graded")
    raise AssertionError("the queue did not drain before the check's time ran out")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A template create refused for invalid content stores nothing and emits no Approval Rule
    Template Change event while a valid create on the same rule is delivered; the same name with
    valid content is then created and its event arrives.
    """
    cc = ctx.client("codecommit")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    root = ctx.unique_name("sim2real-xsvc-arx-")
    refused = f"{root}-refused"
    rule = ctx.unique_name("sim2real-xsvc-arxr-")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-arxq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(
            {
                "source": ["aws.codecommit", _SELF_SOURCE],
                "detail-type": [_DETAIL_TYPE],
                "detail": {"approvalRuleTemplateName": [{"prefix": root}]},
            }
        ),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException")
    )
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "events.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": q_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
                        }
                    ],
                }
            )
        },
    )
    added = events.put_targets(Rule=rule, Targets=[{"Id": "arx", "Arn": q_arn}])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["arx"]), "ResourceNotFoundException")
    )

    # The rule must already match before the refusal is graded.
    stray: list = []
    assert _matching_now(ctx, events, sqs, url, f"{root}-check"), (
        "the rule delivered none of its custom events"
    )

    code, message = _refusal(
        lambda: cc.create_approval_rule_template(
            approvalRuleTemplateName=refused, approvalRuleTemplateContent=_INVALID
        )
    )
    # Registered in case the create was wrongly accepted.
    ctx.on_cleanup(
        _teardown(
            lambda: cc.delete_approval_rule_template(approvalRuleTemplateName=refused),
            "ApprovalRuleTemplateDoesNotExistException",
        )
    )
    assert code == "InvalidApprovalRuleTemplateContentException", f"refusal code was {code!r}"
    assert message == (
        "A version for the approval rule template is required, but no version was provided."
    ), f"refusal message was {message!r}"
    missing, _ = _refusal(
        lambda: cc.get_approval_rule_template(approvalRuleTemplateName=refused)
    )
    assert missing == "ApprovalRuleTemplateDoesNotExistException", (
        f"reading the refused template gave {missing!r}, expected it never to exist"
    )

    # Delivery is best effort, so a lost control is replaced by a fresh one, at most _RESENDS.
    latency = None
    for n in range(_RESENDS):
        control = f"{root}-control{n}"
        cc.create_approval_rule_template(
            approvalRuleTemplateName=control, approvalRuleTemplateContent=_VALID
        )
        ctx.on_cleanup(
            _teardown(
                lambda c=control: cc.delete_approval_rule_template(approvalRuleTemplateName=c),
                "ApprovalRuleTemplateDoesNotExistException",
            )
        )
        latency = _arrival(ctx, sqs, url, control, _ARRIVAL_S, stray, refused)
        if latency is not None:
            break
    assert latency is not None, f"none of {_RESENDS} valid control templates' events arrived"
    _drain(ctx, sqs, url, stray, refused)
    assert refused not in stray, "a created event arrived for the refused template"

    # Absence is held for three times the control's measured latency on the same rule.
    window = max(10.0, 3 * latency)
    stop = time.monotonic() + window
    while time.monotonic() < stop:
        stray.extend(_created_names(sqs, url)[0])
    _drain(ctx, sqs, url, stray, refused)
    leaked = [n for n in stray if n == refused]
    assert leaked == [], f"{len(leaked)} created event(s) arrived for the refused template"
    counts = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert counts == {
        "ApproximateNumberOfMessages": "0",
        "ApproximateNumberOfMessagesNotVisible": "0",
    }, f"the drained queue still counts messages: {counts!r}"

    fixed = None
    for _ in range(_RESENDS):
        cc.create_approval_rule_template(
            approvalRuleTemplateName=refused, approvalRuleTemplateContent=_VALID
        )
        fixed = _arrival(ctx, sqs, url, refused, _ARRIVAL_S, stray)
        if fixed is not None:
            break
        cc.delete_approval_rule_template(approvalRuleTemplateName=refused)
    assert fixed is not None, "the same name with valid content produced no created event"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
