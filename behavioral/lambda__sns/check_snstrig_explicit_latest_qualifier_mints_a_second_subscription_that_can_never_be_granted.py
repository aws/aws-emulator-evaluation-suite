"""snstrig-explicit-latest-qualifier-mints-a-second-subscription-that-can-never-be-granted."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snstrig-explicit-latest-qualifier-mints-a-second-subscription-that-can-never-be-granted"
GROUP = "sns-trigger-representation"
SERVICES = ['lambda', 'sns']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An explicit `:$LATEST` qualifier mints a SECOND SNS subscription, distinct from the
    unqualified function ARN -- and it can never get its own invoke grant: Lambda refuses to scope
    AddPermission to $LATEST at all, so this subscription stays permanently unauthorized.
    """
    tok = ctx.unique_name(_PREFIX)
    fn_arn = _function(ctx, f"{tok}-app-fn", _role(ctx, f"{tok}-role"))
    topic = _topic(ctx, f"{tok}-app-topic")
    plain = _subscribe(ctx, topic, fn_arn)

    qualified_arn = f"{fn_arn}:$LATEST"
    qualified = _subscribe(ctx, topic, qualified_arn)
    assert qualified != plain, (
        f"an explicit :$LATEST qualifier is a different endpoint string and must mint a NEW "
        f"subscription rather than reuse {plain!r}; got {qualified!r}"
    )
    endpoints = sorted(s["Endpoint"] for s in _lambda_subscriptions(ctx, tok))
    assert endpoints == sorted([fn_arn, qualified_arn]), (
        f"the topic must hold the unqualified and :$LATEST-qualified endpoints verbatim, each its "
        f"own subscription: {endpoints!r}"
    )

    _grant(ctx, fn_arn, topic)
    lam = ctx.client("lambda")
    plain_policy = json.loads(lam.get_policy(FunctionName=fn_arn)["Policy"])
    assert plain_policy["Statement"][0]["Action"] == "lambda:InvokeFunction", (
        f"the unqualified grant must show up on GetPolicy for the unqualified function: {plain_policy!r}"
    )

    code, message = _error(lambda: lam.get_policy(FunctionName=qualified_arn))
    assert code == "ResourceNotFoundException", (
        f"a grant on the unqualified function must NOT cover the :$LATEST-qualified identity -- "
        f"GetPolicy on it must refuse, not inherit the unqualified policy; got {code!r}"
    )
    assert message == "The resource you requested does not exist.", (
        f"GetPolicy on the ungranted :$LATEST identity must say the resource itself does not "
        f"exist; got {message!r}"
    )

    grant_code, grant_message = _error(
        lambda: _grant(ctx, fn_arn, topic, sid="sns-invoke-latest", qualifier="$LATEST")
    )
    assert grant_code == "InvalidParameterValueException", (
        f"Lambda must refuse to scope an invoke grant to the :$LATEST qualifier at all -- it is "
        f"the one qualifier AddPermission rejects outright, leaving this subscription with no "
        f"grant it could ever hold; got {grant_code!r}"
    )
    assert grant_message == "We currently do not support adding policies for $LATEST.", (
        f"the refusal must say $LATEST specifically is unsupported for AddPermission; got "
        f"{grant_message!r}"
    )


# ===== helpers (self-contained) =====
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


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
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


def _grant(ctx, function: str, topic_arn: str, sid: str = "sns-invoke",
           qualifier: str | None = None) -> None:
    """The resource-policy half of an SNS trigger. Deleted with the function, so no teardown."""
    kwargs = {"FunctionName": function, "StatementId": sid, "Action": "lambda:InvokeFunction",
              "Principal": "sns.amazonaws.com", "SourceArn": topic_arn}
    if qualifier:
        kwargs["Qualifier"] = qualifier
    ctx.client("lambda").add_permission(**kwargs)


def _lambda_subscriptions(ctx, token: str) -> list[dict]:
    """Every account-wide `lambda` subscription that belongs to this check, across ALL pages.

    ListSubscriptions returns 100 per page in a shared account, so page one is not the answer; the
    token keeps concurrent runs' subscriptions out of the derivation.
    """
    out: list[dict] = []
    for page in ctx.client("sns").get_paginator("list_subscriptions").paginate():
        out += [s for s in page.get("Subscriptions") or []
                if s.get("Protocol") == "lambda"
                and (token in s.get("TopicArn", "") or token in s.get("Endpoint", ""))]
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
