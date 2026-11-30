"""pipe-rendered-body-not-the-source-record-is-what-a-body-filter-policy-matches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipe-rendered-body-not-the-source-record-is-what-a-body-filter-policy-matches"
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


def _remove_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _remove_pipe(pipes, name: str) -> None:
    """Delete the pipe, then wait for it to disappear before its role goes."""
    pipes.delete_pipe(Name=name)
    for _ in range(90):
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name!r} was not gone after its delete")


def _bodies(sqs, url: str) -> list[dict]:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for msg in resp.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:negative-delivery", "cap:c3", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """When a pipe publishes an InputTemplate rendering to SNS, a MessageBody filter policy matches the
    rendered body: a policy on a field only the source record had withholds it, one on a rendered
    field passes it.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-filtering-scope.html
    """
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-pipeflt")
    role = name[:64]

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "pipe-filter"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))

    topic = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": "pipe-filter"}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    # source: the pipe's input; by_source: filtered on a field only the source record carries;
    # by_render: filtered on a rendered field; everything: no filter, the delivery barrier.
    queues: dict[str, tuple[str, str]] = {}
    for leg in ("source", "by_source", "by_render", "everything"):
        url = sqs.create_queue(QueueName=f"{name}-{leg.replace('_', '')}",
                               tags={"sim2real": "pipe-filter"})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        queues[leg] = (url, arn)

    policies = {"by_source": {"kind": ["parcel"]}, "by_render": {"ref": ["P-7"]}, "everything": None}
    for leg, policy in policies.items():
        url, arn = queues[leg]
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                           "Action": "sqs:SendMessage", "Resource": arn,
                           "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
        })})
        attributes = {"RawMessageDelivery": "true"}
        if policy is not None:
            attributes.update(FilterPolicyScope="MessageBody", FilterPolicy=json.dumps(policy))
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn, Attributes=attributes,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    src_url, src_arn = queues["source"]
    iam.put_role_policy(RoleName=role, PolicyName="pipe-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": src_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic},
        ],
    }))

    for attempt in range(10):
        try:
            pipes.create_pipe(
                Name=name, RoleArn=role_arn, Source=src_arn, Target=topic,
                SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
                TargetParameters={"InputTemplate": '{"ref": "<$.body.ref>", "stage": "rendered"}'},
                Tags={"sim2real": "pipe-filter"},
            )
            break
        except ClientError as exc:
            # the service may not be able to assume a role created moments ago
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _remove_pipe(pipes, name), "NotFoundException"))

    state = None
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        state = pipes.describe_pipe(Name=name)["CurrentState"]
        if state == "RUNNING":
            break
        time.sleep(2)
    else:
        raise AssertionError(f"the pipe was still {state!r} after 240 s, expected RUNNING")

    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"ref": "P-7", "kind": "parcel"}))
    rendered = {"ref": "P-7", "stage": "rendered"}

    start = time.monotonic()
    barrier: list[dict] = []
    while time.monotonic() - start < 180 and not barrier:
        barrier = _bodies(sqs, queues["everything"][0])
    latency = time.monotonic() - start
    assert barrier == [rendered], f"the unfiltered subscriber got {barrier!r}, expected [{rendered!r}]"

    matched: list[dict] = []
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and not matched:
        matched = _bodies(sqs, queues["by_render"][0])
    assert matched == [rendered], (
        f"the subscriber filtering on the rendered ref got {matched!r}, expected [{rendered!r}]")

    # The same single publish already reached two subscribers; hold the third for max(10 s, 3L).
    withheld: list[dict] = []
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        withheld += _bodies(sqs, queues["by_source"][0])
    assert withheld == [], (
        "a filter on 'kind', a field the InputTemplate dropped, still matched the published body: "
        f"{withheld!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
