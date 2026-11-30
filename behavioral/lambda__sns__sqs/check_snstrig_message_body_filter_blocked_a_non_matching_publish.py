"""snstrig-message-body-filter-blocked-a-non-matching-publish."""

from __future__ import annotations

import io
import json
import sys
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snstrig-message-body-filter-blocked-a-non-matching-publish"
GROUP = "sns-trigger-delivery-blocked"
SERVICES = ['lambda', 'sns', 'sqs']


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:eventing", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A MessageBody-scoped filter keeps a non-matching publish from invoking the function.
    The filtered function first receives a matching body; then an "audit" body reaches only the
    unfiltered twin on the same topic, which makes the absence meaningful."""
    tok = ctx.unique_name(_PREFIX)
    sink_url, sink_arn = _sink(ctx, f"{tok}-sink")
    filtered, control = f"{tok}-filtered-fn", f"{tok}-control-fn"
    arns = {n: _forwarder(ctx, n, f"{tok}-{k}-role", sink_url, sink_arn)
            for k, n in (("f", filtered), ("c", control))}
    topic = _topic(ctx, f"{tok}-app-topic")
    sns = ctx.client("sns")
    for n in (filtered, control):
        _grant(ctx, n, topic)
    f_sub = _subscribe(ctx, topic, arns[filtered])
    sns.set_subscription_attributes(SubscriptionArn=f_sub, AttributeName="FilterPolicyScope",
                                    AttributeValue="MessageBody")
    sns.set_subscription_attributes(SubscriptionArn=f_sub, AttributeName="FilterPolicy",
                                    AttributeValue=json.dumps({"kind": ["order"]}))
    _subscribe(ctx, topic, arns[control])

    seen: list = []

    def until(pred, kind: str) -> float:
        """Publish a fresh body of `kind` each round until pred(seen) holds; return the latency."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < _DELIVERY_DEADLINE_S:
            sns.publish(TopicArn=topic, Message=json.dumps({"kind": kind,
                                                            "probe": ctx.unique_name("p-")}))
            seen.extend(_records(_drain(ctx, sink_url, 15)))
            if pred(seen):
                return time.monotonic() - t0
        raise AssertionError(f"no {kind!r} delivery satisfied the barrier within "
                             f"{_DELIVERY_DEADLINE_S}s; deliveries seen: {_kinds(seen)!r}")

    def hits(fn_name: str, kind: str) -> int:
        return sum(1 for f, r in seen if f["fn"] == fn_name
                   and json.loads(r["Sns"]["Message"]).get("kind") == kind)

    # Positive control on the filtered subscription: a matching body is delivered to it.
    until(lambda s: hits(filtered, "order") >= 1, "order")
    # Non-matching bodies: wait for the unfiltered twin to receive one, then hold the window.
    latency = until(lambda s: hits(control, "audit") >= 1, "audit")
    window = min(max(3 * latency, 15.0), 120.0)
    seen.extend(_records(_drain(ctx, sink_url, window)))
    assert hits(control, "audit") >= 1, "the unfiltered twin must have received the audit body"
    assert hits(filtered, "audit") == 0, (
        f"the filter admits only kind=order, yet the filtered function received "
        f"{hits(filtered, 'audit')} audit bodies; deliveries: {_kinds(seen)!r}"
    )


def _kinds(seen: list) -> list:
    return [(f["fn"].rsplit("-", 2)[-2], json.loads(r["Sns"]["Message"]).get("kind"))
            for f, r in seen]


#: Per-barrier bound: a first delivery can race a fresh invoke grant.
_DELIVERY_DEADLINE_S = 360.0


_PREFIX = "sim2real-scn-snstrig-"

_NOOP_HANDLER = "def handler(event, context):\n    return None\n"

#: The function under test forwards what it was invoked with — the whole SNS event, plus which
#: function and which qualified ARN ran — to an SQS sink the check reads. Its role grants ONLY
#: sqs:SendMessage on that queue and nothing in logs:*, so an invocation cannot create a
#: /aws/lambda/<fn> log group, which delete_function would not remove and which would outlive the check.
_FORWARDER = (
    "import json, os, boto3\n"
    "_SQS = boto3.client('sqs')\n"
    "def handler(event, context):\n"
    "    _SQS.send_message(QueueUrl=os.environ['SINK_URL'], MessageBody=json.dumps({\n"
    "        'fn': context.function_name, 'invoked': context.invoked_function_arn,\n"
    "        'event': event}))\n"
)

#: Bound on the one refusal a fresh role produces: "The role defined for the function cannot be
#: assumed by Lambda". Retried as that specific error, never slept past.
_ROLE_ASSUME_DEADLINE_S = 90.0


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _role(ctx, name: str, statements: list | None = None) -> str:
    """A Lambda execution role, deleted (inline policies first) at teardown. Returns its ARN."""
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _delete_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for policy in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"role {name}: {exc}") from exc


def _function(ctx, name: str, role_arn: str, code: str = _NOOP_HANDLER,
              env: dict | None = None) -> str:
    """Create a python3.12 function, retrying ONLY the fresh-role refusal, then wait for Active."""
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "index.handler", "Code": {"ZipFile": buf.getvalue()}, "Timeout": 30}
    if env:
        kwargs["Environment"] = {"Variables": env}
    deadline = time.monotonic() + _ROLE_ASSUME_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(**kwargs)["FunctionArn"]
            break
        except ClientError as exc:
            if "cannot be assumed" not in str(exc) or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda: _delete_function(ctx, name))
    state = _poll(lambda: lam.get_function_configuration(FunctionName=name)["State"],
                  lambda s: s != "Pending", timeout_s=120.0,
                  description=f"function {name} leaves Pending")
    assert state == "Active", f"function {name} settled in state {state!r}, expected 'Active'"
    return arn


def _delete_function(ctx, name: str) -> None:
    try:
        ctx.client("lambda").delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"function {name}: {exc}") from exc


def _topic(ctx, name: str) -> str:
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=name)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=arn))
    return arn


def _subscribe(ctx, topic_arn: str, endpoint: str) -> str:
    """Subscribe a Lambda endpoint; the teardown unsubscribes (Unsubscribe is idempotent)."""
    sns = ctx.client("sns")
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="lambda", Endpoint=endpoint,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(lambda: sns.unsubscribe(SubscriptionArn=arn))
    return arn


def _grant(ctx, function: str, topic_arn: str, sid: str = "sns-invoke") -> None:
    """The resource-policy half of an SNS trigger. Deleted with the function, so no teardown."""
    ctx.client("lambda").add_permission(
        FunctionName=function, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="sns.amazonaws.com", SourceArn=topic_arn)


def _lambda_subscriptions(ctx, token: str) -> list[dict]:
    """Every `lambda` subscription in the account whose topic or endpoint carries the token.

    ListSubscriptions pages at 100 and the account may hold other subscriptions, so read all pages.
    """
    out: list[dict] = []
    for page in ctx.client("sns").get_paginator("list_subscriptions").paginate():
        out += [s for s in page.get("Subscriptions") or []
                if s.get("Protocol") == "lambda"
                and (token in s.get("TopicArn", "") or token in s.get("Endpoint", ""))]
    return out


def _arn_function(endpoint: str) -> tuple[str, str | None]:
    """(function name, qualifier or None) out of a Lambda function ARN, parsed by field.

    `arn:<partition>:lambda:<region>:<account>:function:<name>[:<qualifier>]`
    """
    parts = endpoint.split(":")
    assert len(parts) in (7, 8) and parts[2] == "lambda" and parts[5] == "function", (
        f"a lambda subscription endpoint must be a function ARN; got {endpoint!r}"
    )
    return parts[6], (parts[7] if len(parts) == 8 else None)


def _topic_name(topic_arn: str) -> str:
    parts = topic_arn.split(":")
    assert len(parts) == 6 and parts[2] == "sns", f"not a topic ARN: {topic_arn!r}"
    return parts[5]



def _sink(ctx, name: str) -> tuple[str, str]:
    """An SQS queue the forwarder writes to. Returns (url, arn); deleted at teardown."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=name)["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _forwarder(ctx, name: str, role_name: str, sink_url: str, sink_arn: str) -> str:
    """A function that forwards each invocation to the sink; its role can do nothing else."""
    role = _role(ctx, role_name, [{"Effect": "Allow", "Action": "sqs:SendMessage",
                                   "Resource": sink_arn}])
    return _function(ctx, name, role, code=_FORWARDER, env={"SINK_URL": sink_url})


def _drain(ctx, url: str, seconds: float) -> list[dict]:
    """Receive (and delete) everything the sink holds for up to `seconds`; parsed forwarder bodies."""
    sqs = ctx.client("sqs")
    out: list[dict] = []
    deadline = time.monotonic() + seconds
    while True:
        wait = int(max(0, min(10, deadline - time.monotonic())))
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=wait).get("Messages") or []
        for m in msgs:
            out.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if time.monotonic() >= deadline:
            return out


def _records(forwarded: list[dict]) -> list[tuple[dict, dict]]:
    """(forwarder body, SNS record) for every record of every forwarded invocation."""
    return [(f, r) for f in forwarded for r in (f.get("event") or {}).get("Records") or []]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
