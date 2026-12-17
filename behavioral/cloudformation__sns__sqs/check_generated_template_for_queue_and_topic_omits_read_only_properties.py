"""generated-template-for-queue-and-topic-omits-read-only-properties."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generated-template-for-queue-and-topic-omits-read-only-properties"
GROUP = "generated_templates"
SERVICES = ["cloudformation", "sns", "sqs"]

_QUEUE_TYPE = "AWS::SQS::Queue"
_TOPIC_TYPE = "AWS::SNS::Topic"
_TEMPLATE_ID = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:generatedTemplate/[0-9a-f-]{36}$"
)
# The properties the check itself sets on each resource; the rest are service-populated.
_QUEUE_SET = {"QueueName", "Tags", "VisibilityTimeout"}
_TOPIC_SET = {"Tags", "TopicName"}
_QUEUE_URL = re.compile(r"^https://\S+/\d{12}/(?P<name>[A-Za-z0-9_-]+)$")
_TOPIC_ARN = re.compile(r"^arn:aws[a-z-]*:sns:[a-z0-9-]+:\d{12}:(?P<name>[A-Za-z0-9_-]+)$")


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


def _schema(cf, type_name):
    """The registry schema of a public resource type, parsed."""
    described = cf.describe_type(Type="RESOURCE", TypeName=type_name)
    assert described["TypeName"] == type_name, f"DescribeType answered {described['TypeName']!r}"
    return json.loads(described["Schema"])


def _names(pointers):
    """Top-level property names of ``/properties/<Name>`` pointers."""
    return {p.split("/")[2] for p in pointers}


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


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control",
      "resource:account-singleton:cfn-generated-template")
def run(ctx) -> None:
    """A generated template for a queue and a topic made outside a stack carries each by type with
    only writable schema properties (no QueueUrl, Arn or TopicArn) and the names and tags they have.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/generate-IaC.html
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    sns = ctx.client("sns")

    queue_name = ctx.unique_name("sim2real-xsvc-gtq-")
    queue_url = sqs.create_queue(
        QueueName=queue_name, Attributes={"VisibilityTimeout": "40"},
        tags={"sim2real": queue_name},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    m = _QUEUE_URL.match(queue_url)
    assert m and m["name"] == queue_name, f"QueueUrl has the wrong shape: {queue_url!r}"

    topic_name = ctx.unique_name("sim2real-xsvc-gtt-")
    topic_arn = sns.create_topic(
        Name=topic_name, Tags=[{"Key": "sim2real", "Value": topic_name}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    m = _TOPIC_ARN.match(topic_arn)
    assert m and m["name"] == topic_name, f"TopicArn has the wrong shape: {topic_arn!r}"

    template_name = ctx.unique_name("sim2real-xsvc-gt-")
    created = cf.create_generated_template(
        GeneratedTemplateName=template_name,
        Resources=[
            {"ResourceType": _QUEUE_TYPE, "ResourceIdentifier": {"QueueUrl": queue_url}},
            {"ResourceType": _TOPIC_TYPE, "ResourceIdentifier": {"TopicArn": topic_arn}},
        ],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_generated(ctx, cf, template_name),
                             "GeneratedTemplateNotFound"))
    assert _TEMPLATE_ID.match(created["GeneratedTemplateId"]), (
        f"GeneratedTemplateId has the wrong shape: {created['GeneratedTemplateId']!r}")

    described = _wait_generated(cf, template_name, _budget(ctx, 400.0))
    assert described["Status"] == "COMPLETE", (
        f"generation ended {described['Status']!r}: {described.get('StatusReason')!r}")
    assert described["GeneratedTemplateId"] == created["GeneratedTemplateId"], (
        "DescribeGeneratedTemplate names another template id")
    listed = sorted((r["ResourceType"], r["ResourceIdentifier"]) for r in described["Resources"])
    assert listed == sorted([(_QUEUE_TYPE, {"QueueUrl": queue_url}),
                             (_TOPIC_TYPE, {"TopicArn": topic_arn})]), (
        f"the template's resources read back as {listed!r}")

    got = cf.get_generated_template(GeneratedTemplateName=template_name, Format="JSON")
    assert got["Status"] == "COMPLETE", f"GetGeneratedTemplate status {got['Status']!r}"
    body = json.loads(got["TemplateBody"])
    by_type = {}
    for logical_id, resource in body["Resources"].items():
        by_type.setdefault(resource["Type"], []).append((logical_id, resource))
    assert sorted(by_type) == sorted([_QUEUE_TYPE, _TOPIC_TYPE]), (
        f"template resource types {sorted(by_type)!r}")
    assert [len(v) for _, v in sorted(by_type.items())] == [1, 1], (
        f"one resource per type expected, got {by_type!r}")

    queue = by_type[_QUEUE_TYPE][0][1]
    topic = by_type[_TOPIC_TYPE][0][1]
    policies = {t: (r.get("DeletionPolicy"), r.get("UpdateReplacePolicy"))
                for t, r in ((_QUEUE_TYPE, queue), (_TOPIC_TYPE, topic))}
    assert policies == {_QUEUE_TYPE: ("Retain", "Retain"), _TOPIC_TYPE: ("Retain", "Retain")}, (
        f"generated resource policies {policies!r}")

    for type_name, resource, ident in ((_QUEUE_TYPE, queue, "QueueUrl"),
                                       (_TOPIC_TYPE, topic, "TopicArn")):
        schema = _schema(cf, type_name)
        assert schema["primaryIdentifier"] == [f"/properties/{ident}"], (
            f"{type_name} primaryIdentifier {schema['primaryIdentifier']!r}")
        read_only = _names(schema["readOnlyProperties"])
        assert ident in read_only, f"{type_name} readOnlyProperties {sorted(read_only)!r}"
        keys = set(resource["Properties"])
        assert keys <= set(schema["properties"]), (
            f"{type_name} keys outside its schema: {sorted(keys - set(schema['properties']))!r}")
        assert not keys & read_only, (
            f"{type_name} carries read-only properties {sorted(keys & read_only)!r}")

    missing = (sorted(_QUEUE_SET - set(queue["Properties"])),
               sorted(_TOPIC_SET - set(topic["Properties"])))
    assert missing == ([], []), f"set properties absent (queue, topic): {missing!r}"
    qp = queue["Properties"]
    assert (qp.get("QueueName"), str(qp.get("VisibilityTimeout"))) == (queue_name, "40"), (
        f"queue properties {qp!r}")
    assert {"Key": "sim2real", "Value": queue_name} in qp.get("Tags", []), f"queue tags {qp!r}"
    tp = topic["Properties"]
    assert tp.get("TopicName") == topic_name, f"topic properties {tp!r}"
    assert {"Key": "sim2real", "Value": topic_name} in tp.get("Tags", []), f"topic tags {tp!r}"

    # The source resources are read through their own services, untouched by generation.
    attrs = sqs.get_queue_attributes(QueueUrl=queue_url,
                                     AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert attrs == {"VisibilityTimeout": "40"}, f"queue attributes {attrs!r}"
    topic_attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    assert topic_attrs["TopicArn"] == topic_arn, "GetTopicAttributes names another topic"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
