"""pipe-from-a-queue-publishes-only-filtered-transformed-records-to-an-sns-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipe-from-a-queue-publishes-only-filtered-transformed-records-to-an-sns-topic"
GROUP = "cross-service"
SERVICES = ["iam", "pipes", "sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _delete_pipe(pipes, name: str) -> None:
    """Delete the pipe and wait until it is gone, so its role outlives it."""
    pipes.delete_pipe(Name=name)
    for _ in range(90):
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name!r} still present after its delete")


def _await_running(pipes, name: str, budget_s: float = 240) -> None:
    """Poll the pipe until it is RUNNING; raise with its last state when the budget runs out."""
    deadline = time.monotonic() + budget_s
    state = None
    while time.monotonic() < deadline:
        state = pipes.describe_pipe(Name=name)["CurrentState"]
        if state == "RUNNING":
            return
        time.sleep(2)
    raise AssertionError(f"the pipe was still {state!r} after {budget_s:.0f} s, expected RUNNING")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A pipe from an SQS queue to an SNS topic publishes the InputTemplate rendering of each record
    its filter matches, consumes the record it filters out, and the topic fans each result to its
    queue.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-input-transformation.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-filtering.html
    """
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-pipesns")

    role_arn = iam.create_role(
        RoleName=name[:64],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "pipe-sns"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name[:64]), "NoSuchEntity"))

    urls, arns = {}, {}
    for leg in ("src", "out"):
        url = sqs.create_queue(QueueName=f"{name}-{leg}", tags={"sim2real": "pipe-sns"})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        urls[leg] = url
        arns[leg] = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": "pipe-sns"}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sqs.set_queue_attributes(QueueUrl=urls["out"], Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arns["out"],
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arns["out"],
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    iam.put_role_policy(RoleName=name[:64], PolicyName="pipe", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": arns["src"],
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic},
        ],
    }))

    request = {
        "Name": name,
        "RoleArn": role_arn,
        "Source": arns["src"],
        "SourceParameters": {
            "SqsQueueParameters": {"BatchSize": 1},
            "FilterCriteria": {"Filters": [{"Pattern": json.dumps({"body": {"kind": ["shipment"]}})}]},
        },
        "Target": topic,
        "TargetParameters": {"InputTemplate": '{"ref": "<$.body.ref>", "pipe": "<aws.pipes.pipe-name>"}'},
        "Tags": {"sim2real": "pipe-sns"},
    }
    for attempt in range(10):
        try:
            pipes.create_pipe(**request)
            break
        except ClientError as exc:
            # a role created moments ago may not be assumable by the service yet
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _delete_pipe(pipes, name), "NotFoundException"))
    _await_running(pipes, name)

    for ref, kind in (("A-1", "shipment"), ("N-1", "notice"), ("A-2", "shipment")):
        sqs.send_message(QueueUrl=urls["src"], MessageBody=json.dumps({"ref": ref, "kind": kind}))

    got: list[dict] = []
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline and len(got) < 2:
        resp = sqs.receive_message(QueueUrl=urls["out"], MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            got.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=urls["out"], ReceiptHandle=msg["ReceiptHandle"])

    # The filtered-out record is consumed by the pipe: the source drains to empty.
    source_left = None
    drain_deadline = time.monotonic() + 120
    while time.monotonic() < drain_deadline:
        attrs = sqs.get_queue_attributes(
            QueueUrl=urls["src"],
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        source_left = int(attrs["ApproximateNumberOfMessages"]) + int(
            attrs["ApproximateNumberOfMessagesNotVisible"])
        if source_left == 0:
            break
        time.sleep(2)
    assert source_left == 0, f"the source queue still holds {source_left} record(s)"

    resp = sqs.receive_message(QueueUrl=urls["out"], MaxNumberOfMessages=10, WaitTimeSeconds=10)
    got += [json.loads(m["Body"]) for m in resp.get("Messages", [])]
    got.sort(key=lambda b: b.get("ref", ""))
    assert got == [{"ref": "A-1", "pipe": name}, {"ref": "A-2", "pipe": name}], (
        "expected the two shipment records rendered by the InputTemplate and nothing for the "
        f"notice record, got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
