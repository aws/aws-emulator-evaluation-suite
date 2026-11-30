"""snstrig-revoked-invoke-permission-stops-delivery-while-the-granted-twin-still-fires."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snstrig-revoked-invoke-permission-stops-delivery-while-the-granted-twin-still-fires"
GROUP = "sns-trigger-rejected"
SERVICES = ['lambda', 'sns']


@tags("axis:negative-delivery", "cap:c3", "concern:eventing", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Removing a function's SNS invoke statement stops SNS from invoking it, while a twin function
    subscribed to the same topic with its grant intact keeps receiving every message.
    """
    tok = ctx.unique_name(_PREFIX)
    sns, lam = ctx.client("sns"), ctx.client("lambda")
    role = _role(ctx, f"{tok}-role")
    topic = _topic(ctx, f"{tok}-topic")
    granted, revoked = f"{tok}-granted", f"{tok}-revoked"
    for fn in (granted, revoked):
        arn = _function(ctx, fn, role)
        _grant(ctx, fn, topic)
        _subscribe(ctx, topic, arn)

    # Positive control on both wirings: one message reaches both functions. Its latency L calibrates
    # the absence window below.
    started = time.monotonic()
    sns.publish(TopicArn=topic, Message="m0")
    for fn in (granted, revoked):
        _poll(lambda fn=fn: _marks(ctx, fn), lambda m: "m0" in m, timeout_s=_DELIVERY_S,
              interval_s=3.0, description=f"function {fn} logs the first message")
    latency = time.monotonic() - started

    lam.remove_permission(FunctionName=revoked, StatementId="sns-invoke")
    got = _error(lambda: lam.get_policy(FunctionName=revoked))
    expected = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert got == expected, f"GetPolicy after removing the only statement answered {got!r}, expected {expected!r}"

    # The removal may take effect late; converge on a round where the twin receives the message and
    # the revoked function, watched for at least 3L, does not.
    deadline = time.monotonic() + _DELIVERY_S
    rnd = 0
    while True:
        rnd += 1
        mark = f"m{rnd}"
        sns.publish(TopicArn=topic, Message=mark)
        _poll(lambda: _marks(ctx, granted), lambda m, mark=mark: mark in m, timeout_s=_DELIVERY_S,
              interval_s=3.0, description=f"the granted twin logs {mark}")
        window_end = time.monotonic() + max(10.0, 3.0 * latency)
        leaked = False
        while time.monotonic() < window_end:
            if mark in _marks(ctx, revoked):
                leaked = True
                break
            time.sleep(3.0)  # absence window: 3x the positive control's delivery latency
        if not leaked:
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"SNS kept invoking {revoked} after its invoke statement was removed: it logged "
                f"{mark} within {_DELIVERY_S}s, over {rnd} round(s)"
            )


_PREFIX = "sim2real-scn-snstrig-"
_DELIVERY_S = 300.0
_ROLE_ASSUME_DEADLINE_S = 90.0
#: Logs one line per SNS record, naming the message, so delivery is counted in the function's logs.
_HANDLER = (
    "def handler(event, context):\n"
    "    for record in event['Records']:\n"
    "        print('SIM2REAL-MARK ' + record['Sns']['Message'])\n"
)
_TAGS = {"sim2real:managed": "true"}


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _marks(ctx, fn: str) -> set[str]:
    """The message markers function `fn` has logged; none while its log group does not exist yet."""
    logs = ctx.client("logs")
    out: set[str] = set()
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=f"/aws/lambda/{fn}", filterPattern='"SIM2REAL-MARK"'):
            for event in page.get("events") or []:
                out.add(event["message"].split("SIM2REAL-MARK ", 1)[1].strip())
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return out


def _role(ctx, name: str) -> str:
    """A Lambda execution role that may write its own logs, deleted at teardown. Returns its ARN."""
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{_PREFIX}*"}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="logs"))
    return arn


def _reap_log_group(ctx, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it absent; raises past the budget."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _function(ctx, name: str, role_arn: str) -> str:
    """Create a python3.12 function, retrying ONLY the fresh-role refusal, then wait for Active."""
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "index.handler", "Code": {"ZipFile": buf.getvalue()}, "Timeout": 30,
              "Tags": _TAGS}
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))  # pops after the function
    deadline = time.monotonic() + _ROLE_ASSUME_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(**kwargs)["FunctionArn"]
            break
        except ClientError as exc:
            if "cannot be assumed" not in str(exc) or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    state = _poll(lambda: lam.get_function_configuration(FunctionName=name)["State"],
                  lambda s: s != "Pending", timeout_s=120.0,
                  description=f"function {name} leaves Pending")
    assert state == "Active", f"function {name} settled in state {state!r}, expected 'Active'"
    return arn


def _topic(ctx, name: str) -> str:
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=arn))
    return arn


def _subscribe(ctx, topic_arn: str, endpoint: str) -> str:
    """Subscribe a Lambda endpoint; the teardown unsubscribes."""
    sns = ctx.client("sns")
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="lambda", Endpoint=endpoint,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(lambda: sns.unsubscribe(SubscriptionArn=arn))
    return arn


def _grant(ctx, function: str, topic_arn: str, sid: str = "sns-invoke") -> None:
    """The resource-policy half of an SNS trigger; deleted with the function."""
    ctx.client("lambda").add_permission(
        FunctionName=function, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="sns.amazonaws.com", SourceArn=topic_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
