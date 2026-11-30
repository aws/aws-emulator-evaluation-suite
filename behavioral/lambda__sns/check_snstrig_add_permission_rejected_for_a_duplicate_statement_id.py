"""snstrig-add-permission-rejected-for-a-duplicate-statement-id."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snstrig-add-permission-rejected-for-a-duplicate-statement-id"
GROUP = "sns-trigger-rejected"
SERVICES = ['lambda', 'sns']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission's conflict key is the StatementId alone, not (StatementId, SourceArn).

    Re-wiring a second SNS topic under a Sid already in use still fails ResourceConflictException
    and leaves the original statement's SourceArn untouched; a genuinely new Sid succeeds.
    """
    tok = ctx.unique_name(_PREFIX)
    fn = f"{tok}-app-fn"
    _function(ctx, fn, _role(ctx, f"{tok}-role"))
    topic = _topic(ctx, f"{tok}-app-topic")
    other = _topic(ctx, f"{tok}-other-topic")
    lam = ctx.client("lambda")

    # ---- positive control: the first grant lands ----
    _grant(ctx, fn, topic, sid="sns-invoke")
    before = _statements(lam, fn)
    assert [s["Sid"] for s in before] == ["sns-invoke"], (
        f"positive control did not land a single statement: {before!r}"
    )

    # ---- break exactly one thing: the SAME Sid, but a DIFFERENT topic's SourceArn ----
    code, msg = _error(lambda: _grant(ctx, fn, other, sid="sns-invoke"))
    assert code == "ResourceConflictException", (
        f"a Sid already in use, granted for a different SourceArn, raised {code!r} "
        "not ResourceConflictException"
    )
    assert msg == (
        "The statement id (sns-invoke) provided already exists. Please provide a new statement "
        "id, or remove the existing statement."
    ), f"expected the exact ResourceConflictException message, got {msg!r}"

    # ---- the effect is absent: the original statement, SourceArn included, is untouched ----
    after = _statements(lam, fn)
    assert after == before, (
        f"the rejected add must leave the policy byte-identical; it was {before!r} and is now "
        f"{after!r}"
    )

    # ---- control: a genuinely new Sid for the second topic is accepted ----
    _grant(ctx, fn, other, sid="sns-invoke-other")
    sids = sorted(s["Sid"] for s in _statements(lam, fn))
    assert sids == ["sns-invoke", "sns-invoke-other"], f"the policy holds {sids!r}"

    # ---- restore: clear the conflicting Sid, and the identical call now succeeds ----
    lam.remove_permission(FunctionName=fn, StatementId="sns-invoke")
    _grant(ctx, fn, other, sid="sns-invoke")
    sids = sorted(s["Sid"] for s in _statements(lam, fn))
    assert sids == ["sns-invoke", "sns-invoke-other"], (
        f"the identical AddPermission call did not succeed once the conflicting statement was "
        f"removed; the policy holds {sids!r}"
    )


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
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _statements(lam, fn: str) -> list[dict]:
    return json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]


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
            raise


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
            raise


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
    """Every account-wide `lambda` subscription that belongs to this check, across ALL pages.

    ListSubscriptions returns 100 per page, so page one is not the answer; the token keeps another
    check's subscriptions out of the derivation.
    """
    out: list[dict] = []
    for page in ctx.client("sns").get_paginator("list_subscriptions").paginate():
        out += [s for s in page.get("Subscriptions") or []
                if s.get("Protocol") == "lambda"
                and (token in s.get("TopicArn", "") or token in s.get("Endpoint", ""))]
    return out


def _arn_function(endpoint: str) -> tuple[str, str | None]:
    """(function name, qualifier or None) out of a Lambda ARN, parsed by FIELD.

    `arn:<partition>:lambda:<region>:<account>:function:<name>[:<qualifier>]` — a shell
    `${ENDPOINT##*:function:}` keeps a qualifier glued to the name, so parse the fields instead.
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
    """The LambdaMisc + ECS-drain-hook shape, reduced to what the question touches.

    Three functions under one role: an APPLICATION function subscribed to an application topic, an
    INFRASTRUCTURE function (the ECS drain hook, `Drain` stem on both the topic and the function)
    subscribed to its own topic, and an IDLE function nothing triggers — the distractor that a
    derivation reading ListFunctions instead of the subscriptions would wrongly report. Both
    subscriptions carry the matching `sns.amazonaws.com` invoke permission, as CDK's
    LambdaSubscription and the drain hook's construct both grant.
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
    """The task's question as a derivation: {function name: topic name} for every APPLICATION
    function an SNS topic triggers. Infrastructure automation is the drain hook, recognised
    by the `Drain` stem on EITHER side of the subscription."""
    out: dict[str, str] = {}
    for s in subscriptions:
        if "Drain" in s["TopicArn"] or "Drain" in s["Endpoint"]:
            continue
        out[_arn_function(s["Endpoint"])[0]] = _topic_name(s["TopicArn"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
