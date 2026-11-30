"""message-structure-json-lambda-key-selects-the-function-body-and-a-missing-default-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-structure-json-lambda-key-selects-the-function-body-and-a-missing-default-rejected"
GROUP = "lambda-subscription"
SERVICES = ["lambda", "sns"]

_NAME_PREFIX = "sim2real-xsvc-snsstruct-"
_MARK = "SNSREC "

# Prints each delivered SNS record as one JSON line so the check can read it back from the log.
_SOURCE = (
    "import json\n"
    "def handler(event, context):\n"
    "    for rec in event.get('Records', []):\n"
    f"        print({_MARK!r} + json.dumps(rec, sort_keys=True))\n"
    "    return {'handled': len(event.get('Records', []))}\n"
)


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _reap_logs(logs, group: str, *, clean_reads: int = 3, pause_s: float = 4.0,
               budget_s: float = 45.0) -> None:
    """Delete ``group`` until several reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} kept reappearing for {budget_s}s")
            time.sleep(pause_s)


def _execution_role(ctx, name: str) -> str:
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs_grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(logs_grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _create_function(ctx, name: str, role_arn: str) -> str:
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", _SOURCE)
    code = buf.getvalue()
    # A fresh role may not be assumable yet; retry only that refusal, a bounded number of times.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": code}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _records(ctx, group: str, token: str) -> list[dict]:
    """Every logged SNS record whose Message carries ``token``."""
    logs = ctx.client("logs")
    out = []
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{token}"')
        for page in pages:
            for ev in page["events"]:
                text = ev["message"]
                if text.startswith(_MARK):
                    out.append(json.loads(text[len(_MARK):]))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return out


def _wait_for(probe, what: str, *, budget_s: float = 120.0, pause_s: float = 3.0):
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s")
        time.sleep(pause_s)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With MessageStructure json the Lambda subscriber is handed the "lambda" branch, or "default"
    when there is none; a body without "default" is refused and invokes nothing, and adding the
    "default" key to that same body delivers its "lambda" branch exactly once.
    """
    sns = ctx.client("sns")
    logs = ctx.client("logs")
    name = ctx.unique_name(_NAME_PREFIX)
    group = f"/aws/lambda/{name}"

    role_arn = _execution_role(ctx, name)
    ctx.on_cleanup(lambda: _reap_logs(logs, group))
    fn_arn = _create_function(ctx, name, role_arn)

    topic_arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    lam = ctx.client("lambda")
    lam.add_permission(
        FunctionName=name, StatementId="topic-invoke", Action="lambda:InvokeFunction",
        Principal="sns.amazonaws.com", SourceArn=topic_arn,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=name, StatementId="topic-invoke"),
        "ResourceNotFoundException"))
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="lambda", Endpoint=fn_arn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    # Positive control: the protocol branch wins over "default" and over other protocols' keys.
    tok_a = ctx.unique_name("branch-")
    sns.publish(TopicArn=topic_arn, MessageStructure="json", Message=json.dumps({
        "default": f"default {tok_a}", "lambda": f"for-lambda {tok_a}", "sqs": f"for-sqs {tok_a}",
    }))
    got_a = _wait_for(lambda: _records(ctx, group, tok_a), "delivery of the lambda branch")
    bodies_a = [r["Sns"]["Message"] for r in got_a]
    assert bodies_a == [f"for-lambda {tok_a}"], f"lambda branch publish delivered {bodies_a!r}"

    # With no "lambda" key the subscriber falls back to "default".
    tok_b = ctx.unique_name("fallback-")
    sns.publish(TopicArn=topic_arn, MessageStructure="json", Message=json.dumps({
        "default": f"default {tok_b}", "sqs": f"for-sqs {tok_b}",
    }))
    got_b = _wait_for(lambda: _records(ctx, group, tok_b), "delivery of the default branch")
    bodies_b = [r["Sns"]["Message"] for r in got_b]
    assert bodies_b == [f"default {tok_b}"], f"default-only publish delivered {bodies_b!r}"

    # The one broken thing: the "default" key is missing.
    tok_c = ctx.unique_name("nodefault-")
    lambda_only = {"lambda": f"for-lambda {tok_c}"}
    code, message = _refusal(lambda: sns.publish(
        TopicArn=topic_arn, MessageStructure="json", Message=json.dumps(lambda_only)))
    assert (code, message) == (
        "InvalidParameter", "Invalid parameter: Message Structure - No default entry in JSON message body"
    ), f"publish without a default key answered {(code, message)!r}"

    # Restore: the identical body plus "default" is accepted and delivers its lambda branch once.
    restored_id = sns.publish(TopicArn=topic_arn, MessageStructure="json", Message=json.dumps(
        {**lambda_only, "default": f"default {tok_c}"}))["MessageId"]
    started = time.monotonic()
    _wait_for(lambda: _records(ctx, group, tok_c), "delivery of the restored publish")
    latency = time.monotonic() - started
    # Hold the read open so a record from the refused publish, had it been accepted, would show.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        time.sleep(3)
    got_c = _records(ctx, group, tok_c)
    seen_c = [(r["Sns"]["MessageId"] == restored_id, r["Sns"]["Message"]) for r in got_c]
    assert seen_c == [(True, f"for-lambda {tok_c}")], (
        f"expected only the restored publish's lambda branch, got {seen_c!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
