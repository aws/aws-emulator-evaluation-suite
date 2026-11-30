"""sns-publish-task-camel-case-parameter-rejected-while-pascal-case-delivers."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-publish-task-camel-case-parameter-rejected-while-pascal-case-delivers"
GROUP = "sns-publish-task"
SERVICES = ["sns", "sqs", "stepfunctions"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _machine_names(sfn) -> set:
    return {
        m["name"]
        for page in sfn.get_paginator("list_state_machines").paginate()
        for m in page["stateMachines"]
    }


def _notify(params: dict) -> str:
    return json.dumps({
        "StartAt": "Notify",
        "States": {"Notify": {
            "Type": "Task",
            "Resource": "arn:aws:states:::sns:publish",
            "Parameters": params,
            "End": True,
        }},
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """The SNS publish integration takes its parameters in PascalCase: a camelCase topicArn is
    refused at definition time, while TopicArn publishes a message the subscribed queue receives.
    """
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    sm_tags = [{"key": "sim2real", "value": CHECK}]

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-topic-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    # The machine role and its grant come early so the grant is in effect by the run.
    role = ctx.unique_name("sim2real-xsvc-sfnr-")
    iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
                    AssumeRolePolicyDocument=json.dumps({
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow",
                                       "Principal": {"Service": "states.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}],
                    }))
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="publish-one-topic", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    queue_name = ctx.unique_name("sim2real-xsvc-inbox-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    refused = ctx.unique_name("sim2real-xsvc-sm-")
    got = _refusal(lambda: sfn.create_state_machine(
        name=refused, roleArn=role_arn, tags=sm_tags,
        definition=_notify({"topicArn": topic_arn, "Message.$": "$.note"}),
    ))
    expected = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The field \"topicArn\" is "
        "not supported by Step Functions. Did you mean 'TopicArn'? at /States/Notify/Parameters'",
    )
    assert got == expected, f"a publish Task with a camelCase topicArn was answered {got!r}"
    assert refused not in _machine_names(sfn), (
        "the refused camelCase definition still left a state machine behind"
    )

    machine = ctx.unique_name("sim2real-xsvc-sm-")
    machine_arn = None
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine, roleArn=role_arn, tags=sm_tags,
                definition=_notify({"TopicArn": topic_arn, "Message.$": "$.note"}),
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by the service principal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                             "StateMachineDoesNotExist"))

    # fixed-wait: no API reports when a new inline grant takes effect, and a run started
    # before it does would fail inside the integration rather than be refused.
    time.sleep(20)
    note = f"dispatch {uuid.uuid4()}"
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps({"note": note}))["executionArn"]
    desc = None
    for _ in range(50):
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"the PascalCase publish run ended {desc['status']!r}: {desc.get('error')!r} "
        f"{desc.get('cause')!r}"
    )
    published_id = json.loads(desc["output"]).get("MessageId")
    assert isinstance(published_id, str) and published_id, (
        f"the publish Task output carries no MessageId: {desc['output']!r}"
    )

    bodies: list = []
    deadline = time.monotonic() + 60
    while not bodies and time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=10).get("Messages", [])
        bodies.extend(json.loads(m["Body"]) for m in msgs)
    assert len(bodies) == 1, f"the queue received {len(bodies)} notification(s), expected 1"
    envelope = bodies[0]
    assert envelope.get("Type") == "Notification", f"the delivery is {envelope.get('Type')!r}"
    assert envelope.get("MessageId") == published_id, (
        "the delivered notification's MessageId differs from the one the publish Task returned"
    )
    assert envelope.get("TopicArn") == topic_arn, "the delivered notification names another topic"
    assert envelope.get("Message") == note, (
        f"the delivered message is {envelope.get('Message')!r}, expected {note!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
