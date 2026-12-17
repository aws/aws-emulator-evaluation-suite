"""generated-template-keyed-by-a-non-identifier-property-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generated-template-keyed-by-a-non-identifier-property-rejected"
GROUP = "generated_templates"
SERVICES = ["cloudformation", "sns", "sqs"]

_QUEUE_TYPE = "AWS::SQS::Queue"
_TOPIC_TYPE = "AWS::SNS::Topic"


def _budget(ctx, own_s, floor_s=30.0, margin_s=20.0):
    """A wait bounded by what is left of the check's own budget, never below ``floor_s``."""
    left = ctx.time_left()
    return own_s if left is None else max(floor_s, min(own_s, left - margin_s))


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_generated(cf, name, timeout_s):
    """Poll DescribeGeneratedTemplate until COMPLETE or FAILED; return the description."""
    deadline = time.monotonic() + timeout_s
    while True:
        described = cf.describe_generated_template(GeneratedTemplateName=name)
        if described["Status"] in ("COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"generated template still {described['Status']!r}")
        time.sleep(2)


def _delete_generated(ctx, cf, name):
    """Delete a generated template once no generation runs on it (a running one refuses)."""
    _wait_generated(cf, name, _budget(ctx, 300.0, floor_s=10.0, margin_s=5.0))
    cf.delete_generated_template(GeneratedTemplateName=name)


def _refusal(fn, undo):
    """``(code, message)`` of the refused call; a success registers ``undo`` and fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    undo()
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "resource:account-singleton:cfn-generated-template")
def run(ctx) -> None:
    """CreateGeneratedTemplate keying a queue by QueueName, not its primary identifier QueueUrl, is
    refused and creates no template, while the same request keyed by QueueUrl on the same live queue
    and topic generates both: the live resources and the asynchronous control are that contrast.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    sns = ctx.client("sns")

    queue_name = ctx.unique_name("sim2real-xsvc-gtkq-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": queue_name})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert queue_url.rsplit("/", 1)[-1] == queue_name, f"QueueUrl {queue_url!r}"
    topic_name = ctx.unique_name("sim2real-xsvc-gtkt-")
    topic_arn = sns.create_topic(
        Name=topic_name, Tags=[{"Key": "sim2real", "Value": topic_name}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert topic_arn.split(":")[-1] == topic_name, f"TopicArn {topic_arn!r}"

    def resources(queue_key):
        return [
            {"ResourceType": _QUEUE_TYPE, "ResourceIdentifier": queue_key},
            {"ResourceType": _TOPIC_TYPE, "ResourceIdentifier": {"TopicArn": topic_arn}},
        ]

    # Only the queue's key is broken: QueueName is a property, QueueUrl its primary identifier.
    bad_name = ctx.unique_name("sim2real-xsvc-gtk-bad-")
    got = _refusal(
        lambda: cf.create_generated_template(GeneratedTemplateName=bad_name,
                                             Resources=resources({"QueueName": queue_name})),
        lambda: ctx.on_cleanup(lambda: _delete_generated(ctx, cf, bad_name)),
    )
    code, msg = got[0], got[1] or ""
    assert code == "ValidationError", f"expected ValidationError, got {got!r}"
    assert (msg.startswith("Primary identifier provided for resource {QueueName=")
            and msg.endswith("} is not valid")), f"refusal message off template: {msg!r}"
    assert queue_name in msg, f"the refusal does not echo the queue's key: {msg!r}"
    absent = _refusal(lambda: cf.describe_generated_template(GeneratedTemplateName=bad_name),
                      lambda: ctx.on_cleanup(lambda: _delete_generated(ctx, cf, bad_name)))
    # A trailing parenthesised service detail carries a request id, so it is dropped when present.
    code, msg = absent[0], re.sub(r" \([^()]*\)$", "", absent[1] or "")
    assert code == "GeneratedTemplateNotFound", (
        f"the refused template must not exist; DescribeGeneratedTemplate answered {absent!r}")
    assert msg.startswith("Template with arn ") and msg.endswith(" does not exist"), (
        f"not-found message off template: {absent[1]!r}")
    assert bad_name in msg, f"the not-found message does not name the template: {msg!r}"

    # Control: the identical request keyed by the queue's primary identifier generates both.
    good_name = ctx.unique_name("sim2real-xsvc-gtk-good-")
    cf.create_generated_template(GeneratedTemplateName=good_name,
                                 Resources=resources({"QueueUrl": queue_url}))
    ctx.on_cleanup(_teardown(lambda: _delete_generated(ctx, cf, good_name),
                             "GeneratedTemplateNotFound"))
    described = _wait_generated(cf, good_name, _budget(ctx, 400.0))
    assert described["Status"] == "COMPLETE", (
        f"the control generation ended {described['Status']!r}")
    body = json.loads(cf.get_generated_template(GeneratedTemplateName=good_name,
                                                Format="JSON")["TemplateBody"])
    names = sorted((r["Type"], r["Properties"].get("QueueName") or r["Properties"].get("TopicName"))
                   for r in body["Resources"].values())
    assert names == sorted([(_QUEUE_TYPE, queue_name), (_TOPIC_TYPE, topic_name)]), (
        f"the control template declares {names!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
