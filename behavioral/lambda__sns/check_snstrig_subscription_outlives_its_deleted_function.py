"""snstrig-subscription-outlives-its-deleted-function."""

from __future__ import annotations

import io
import json
import sys
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snstrig-subscription-outlives-its-deleted-function"
GROUP = "sns-trigger-lifecycle"
SERVICES = ['lambda', 'sns']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a function does not delete the SNS subscription that triggers it.
    After GetFunction stops finding the function, the subscription stays confirmed with the same
    endpoint, is still listed, and Publish to the topic still returns a MessageId."""
    tok = ctx.unique_name(_PREFIX)
    fn = f"{tok}-app-fn"
    fn_arn = _function(ctx, fn, _role(ctx, f"{tok}-role"))
    topic = _topic(ctx, f"{tok}-app-topic")
    _grant(ctx, fn, topic)
    sub = _subscribe(ctx, topic, fn_arn)
    lam, sns = ctx.client("lambda"), ctx.client("sns")
    live = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    assert live == fn_arn, f"GetFunction must resolve {fn!r} to {fn_arn!r} before the delete; got {live!r}"

    lam.delete_function(FunctionName=fn)
    code = _poll(lambda: _absent(lambda: lam.get_function(FunctionName=fn)),
                 lambda c: c[0] != _SUCCEEDED, timeout_s=60.0,
                 description=f"GetFunction stops finding {fn}")
    expected = ("ResourceNotFoundException", f"Function not found: {fn_arn}")
    assert code == expected, f"GetFunction on the deleted function raised {code!r}"

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert (attrs.get("Endpoint"), attrs.get("PendingConfirmation")) == (fn_arn, "false"), (
        f"the subscription must survive the function's deletion unchanged; it reads {attrs!r}"
    )
    listed = [s["SubscriptionArn"] for s in _lambda_subscriptions(ctx, tok)]
    assert listed == [sub], f"the orphaned subscription must still be listed; listed {listed!r}"
    msg = sns.publish(TopicArn=topic, Message="orphan")["MessageId"]
    assert msg, "Publish to a topic whose only subscriber is gone must still return a MessageId"


_SUCCEEDED = "<succeeded>"


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or (_SUCCEEDED, "") while it still succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED, ""


_PREFIX = "sim2real-scn-snstrig-"

#: The functions here are SUBSCRIPTION ENDPOINTS, never invoked: the claims are about what SNS and
#: Lambda record, not what the code does. A no-op handler, and an execution role with no permissions
#: at all, so nothing here can write a log group that would outlive the check.
_NOOP_HANDLER = "def handler(event, context):\n    return None\n"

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


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises. Raises when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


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
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _delete_role(ctx, name: str) -> None:
    """Teardown: already gone is not a leak; any other failure raises."""
    iam = ctx.client("iam")
    try:
        for policy in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _function(ctx, name: str, role_arn: str, code: str = _NOOP_HANDLER,
              env: dict | None = None) -> str:
    """Create a python3.12 function, retrying ONLY the fresh-role refusal, then wait for Active."""
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "index.handler", "Code": {"ZipFile": buf.getvalue()}, "Timeout": 30,
              "Tags": {"sim2real": "true"}}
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
    """Teardown: already gone is not a leak; any other failure raises."""
    try:
        ctx.client("lambda").delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _topic(ctx, name: str) -> str:
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": "true"}])["TopicArn"]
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


def _estate(ctx, tok: str) -> dict:
    """An app function on its topic, an ECS drain hook (`Drain` stem) on its own topic, and an idle
    function nothing triggers; both subscribed functions grant sns.amazonaws.com invoke.
    """
    role = _role(ctx, f"{tok}-role")
    names = {"app": f"{tok}-app-fn", "drain": f"{tok}-DrainECSHookFunction",
             "idle": f"{tok}-idle-fn"}
    fn_arns = {k: _function(ctx, n, role) for k, n in names.items()}
    topics = {"app": _topic(ctx, f"{tok}-app-topic"),
              "drain": _topic(ctx, f"{tok}-LifecycleHookDrainHookTopic")}
    subs = {}
    for k in ("app", "drain"):
        _grant(ctx, names[k], topics[k])
        subs[k] = _subscribe(ctx, topics[k], fn_arns[k])
    return {"names": names, "fn_arns": fn_arns, "topics": topics, "subs": subs}


def _derive(subscriptions: list[dict]) -> dict[str, str]:
    """{function name: topic name} for every application function an SNS topic triggers; the
    drain hook is recognised by the `Drain` stem on either side of the subscription."""
    out: dict[str, str] = {}
    for s in subscriptions:
        if "Drain" in s["TopicArn"] or "Drain" in s["Endpoint"]:
            continue
        out[_arn_function(s["Endpoint"])[0]] = _topic_name(s["TopicArn"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
