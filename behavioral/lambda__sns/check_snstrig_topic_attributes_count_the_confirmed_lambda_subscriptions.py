"""snstrig-topic-attributes-count-the-confirmed-lambda-subscriptions."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snstrig-topic-attributes-count-the-confirmed-lambda-subscriptions"
GROUP = "sns-trigger-representation"
SERVICES = ['lambda', 'sns']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTopicAttributes' SubscriptionsConfirmed, polled to convergence, counts an unqualified and
    an alias-qualified endpoint of one function as two, agreeing with ListSubscriptionsByTopic —
    distinguishing it from a hard-coded or write-time count."""
    tok = ctx.unique_name(_PREFIX)
    fn = f"{tok}-app-fn"
    fn_arn = _function(ctx, fn, _role(ctx, f"{tok}-role"))
    lam = ctx.client("lambda")
    version = lam.publish_version(FunctionName=fn)["Version"]
    alias_arn = lam.create_alias(FunctionName=fn, Name="live", FunctionVersion=version)["AliasArn"]
    topic = _topic(ctx, f"{tok}-app-topic")
    subs = sorted([_subscribe(ctx, topic, fn_arn), _subscribe(ctx, topic, alias_arn)])

    listed = sorted(s["SubscriptionArn"] for s in
                    ctx.client("sns").list_subscriptions_by_topic(TopicArn=topic)["Subscriptions"])
    assert listed == subs, f"the topic lists {listed!r}, expected the two subscriptions {subs!r}"

    attrs = _poll(
        lambda: ctx.client("sns").get_topic_attributes(TopicArn=topic)["Attributes"],
        lambda a: a.get("SubscriptionsConfirmed") == "2",
        timeout_s=_COUNTER_DEADLINE_S, interval_s=5.0,
        description="SubscriptionsConfirmed converges to 2")
    got = {k: attrs.get(k) for k in ("SubscriptionsConfirmed", "SubscriptionsPending",
                                     "SubscriptionsDeleted")}
    assert got == {"SubscriptionsConfirmed": "2", "SubscriptionsPending": "0",
                   "SubscriptionsDeleted": "0"}, f"topic counters read {got!r}"


#: The counters are refreshed by SNS on its own cadence (about 60 s, measured); bounded well past it.
_COUNTER_DEADLINE_S = 240.0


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
