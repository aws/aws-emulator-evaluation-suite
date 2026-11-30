"""refarch-mq-esm-rejected-when-rabbitmq-broker-does-not-exist."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "refarch-mq-esm-rejected-when-rabbitmq-broker-does-not-exist"
GROUP = "server-side"
SERVICES = ["lambda", "mq"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An event source mapping naming a nonexistent Amazon MQ RabbitMQ broker is rejected with
    ResourceNotFoundException and creates no mapping, while the same function accepts an SQS mapping,
    so the refusal is about the broker reference, not the function.
    """
    lam = ctx.client("lambda")
    account = ctx.account

    role_arn = _create_lambda_role(ctx)
    # Lambda validates the function before the broker, so the function must exist for the broker
    # reference to be what is refused.
    function_name = _create_function(ctx, role_arn)
    secret_arn = _create_secret(ctx)

    absent_broker = ctx.unique_name("sim2real-mq-nobroker-")
    fake_arn = (f"arn:aws:mq:{ctx.region}:{account}:broker:{absent_broker}:"
                f"b-00000000-0000-0000-0000-000000000000")

    # the broker really is absent
    brokers = [b["BrokerName"] for b in _list_all_brokers(ctx)]
    assert absent_broker not in brokers, (
        f"{absent_broker!r} must not exist; ListBrokers returned {brokers!r}"
    )

    code, message = _error(lambda: lam.create_event_source_mapping(
        EventSourceArn=fake_arn,
        FunctionName=function_name,
        Queues=["testQueue"],
        BatchSize=1,
        SourceAccessConfigurations=[
            {"Type": "BASIC_AUTH", "URI": secret_arn},
            {"Type": "VIRTUAL_HOST", "URI": "/"},
        ],
    ))
    assert code == "ResourceNotFoundException", (
        f"an ESM naming the nonexistent broker {fake_arn!r} must be rejected "
        f"ResourceNotFoundException, got {code!r}"
    )
    expected = "The broker resource: eventSourceArn you requested does not exist."
    assert message == expected, (
        f"the refusal's message is {message!r}, expected {expected!r}"
    )

    # the effect is ABSENT: nothing was created for that ARN, and the function has no mapping at all
    for_arn = _list_all_esms(lam, EventSourceArn=fake_arn)
    assert for_arn == [], (
        f"the rejected call must create no mapping; ListEventSourceMappings for the fake ARN "
        f"returned {[m.get('UUID') for m in for_arn]!r}"
    )
    for_fn = _list_all_esms(lam, FunctionName=function_name)
    assert for_fn == [], (
        f"the function must have no event source mapping at this point, it has "
        f"{[(m.get('UUID'), m.get('EventSourceArn')) for m in for_fn]!r}"
    )

    # positive control, same file: the same function accepts a mapping whose source DOES exist
    queue_arn = _create_queue(ctx)
    created = lam.create_event_source_mapping(
        EventSourceArn=queue_arn, FunctionName=function_name, BatchSize=1
    )
    uuid = created["UUID"]
    ctx.on_cleanup(lambda: _delete_esm(ctx, uuid))
    assert created["EventSourceArn"] == queue_arn, (
        f"the accepted mapping must name the queue it was given, got "
        f"{created['EventSourceArn']!r}"
    )
    mapping = _poll_until(
        lambda: lam.get_event_source_mapping(UUID=uuid),
        lambda m: m["State"] == "Enabled",
        timeout_s=300.0, interval_s=5.0, description=f"esm {uuid} Enabled",
    )
    assert mapping["State"] == "Enabled", (
        f"the control mapping must reach Enabled, it is {mapping['State']!r}"
    )
    assert mapping["FunctionArn"].endswith(f":function:{function_name}"), (
        f"the control mapping must target the same function, it targets "
        f"{mapping['FunctionArn']!r}"
    )
    now = _list_all_esms(lam, FunctionName=function_name)
    assert [m["UUID"] for m in now] == [uuid], (
        f"the function must now have exactly the one control mapping, it has "
        f"{[m.get('UUID') for m in now]!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises if the call unexpectedly SUCCEEDS.

    The message is returned too, because a code alone accepts any refusal.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _list_all_esms(lam, **filters) -> list[dict]:
    out: list[dict] = []
    if lam.can_paginate("list_event_source_mappings"):
        for page in lam.get_paginator("list_event_source_mappings").paginate(**filters):
            out.extend(page.get("EventSourceMappings") or [])
        return out
    marker = None
    while True:
        kw = dict(filters)
        if marker:
            kw["Marker"] = marker
        resp = lam.list_event_source_mappings(**kw)
        out.extend(resp.get("EventSourceMappings") or [])
        marker = resp.get("NextMarker")
        if not marker:
            return out


def _list_all_brokers(ctx) -> list[dict]:
    mq = ctx.client("mq")
    out: list[dict] = []
    token = None
    while True:
        kw = {"MaxResults": 100}
        if token:
            kw["NextToken"] = token
        resp = mq.list_brokers(**kw)
        out.extend(resp.get("BrokerSummaries") or [])
        token = resp.get("NextToken")
        if not token:
            return out


def _create_lambda_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mq-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Description="sim2real refarch-mq lambda execution role",
        Tags=[{"Key": "sim2real", "Value": "refarch-mq"}, {"Key": "sim2real:managed", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    # The SQS policy makes the positive control possible: without ReceiveMessage,
    # CreateEventSourceMapping refuses the queue with the SAME error code as the fake broker.
    for policy in (
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole",
    ):
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p))
    # Without mq:DescribeBroker Lambda refuses any broker ARN with InvalidParameterValueException for
    # the role, so grant it to make the refusal about the broker reference.
    iam.put_role_policy(RoleName=name, PolicyName="mq-source", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["mq:DescribeBroker", "secretsmanager:GetSecretValue",
                       "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface",
                       "ec2:DescribeNetworkInterfaces", "ec2:DescribeSecurityGroups",
                       "ec2:DescribeSubnets", "ec2:DescribeVpcs"],
            "Resource": "*",
        }],
    }))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="mq-source"))
    # no settle sleep: _create_function's bounded retry is the role-propagation barrier
    return arn


def _create_function(ctx, role_arn: str) -> str:
    """A minimal RabbitMQ-shaped consumer, retrying the create while the role becomes assumable."""
    from botocore.exceptions import ClientError

    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-mq-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(
            "index.py",
            "def handler(event, context):\n"
            "    return {'queues': sorted(event.get('rmqMessagesByQueue', {}))}\n",
        )
    last = None
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else min(60.0, left))
    while time.monotonic() < deadline:
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30,
                Tags={"sim2real": "refarch-mq"},
            )
            ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
            ctx.on_cleanup(lambda: _delete_log_group(ctx, f"/aws/lambda/{name}"))
            return name
        except ClientError as exc:  # noqa: PERF203 - the retry IS the barrier
            code = exc.response["Error"]["Code"]
            last = f"{code}: {exc.response['Error'].get('Message')}"
            if code != "InvalidParameterValueException":
                raise
            time.sleep(2)
    raise AssertionError(f"CreateFunction never succeeded with a fresh role: {last}")


def _create_secret(ctx) -> str:
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-mq-secret-")
    arn = sm.create_secret(
        Name=name,
        Description="sim2real refarch-mq broker credentials",
        SecretString='{"username":"admin","password":"Sim2Real-Passw0rd-1234"}',
        Tags=[{"Key": "sim2real", "Value": "refarch-mq"}],
    )["ARN"]
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True))
    return arn


def _create_queue(ctx) -> str:
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-mq-queue-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "refarch-mq"})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]


def _delete_esm(ctx, uuid: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_log_group(ctx, group: str) -> None:
    """delete_function does not remove /aws/lambda/<fn>, and this check never invokes, so one
    delete is enough -- but the group may not exist at all."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("logs").delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
