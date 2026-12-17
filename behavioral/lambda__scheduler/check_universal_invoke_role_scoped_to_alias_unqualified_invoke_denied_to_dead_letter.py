"""universal-invoke-role-scoped-to-alias-unqualified-invoke-denied-to-dead-letter."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "universal-invoke-role-scoped-to-alias-unqualified-invoke-denied-to-dead-letter"
GROUP = "universal-target"
SERVICES = ["lambda", "scheduler"]

_INVOKE_TARGET = "arn:aws:scheduler:::aws-sdk:lambda:invoke"
_TAG = {"sim2real": "universal-invoke-alias-scope"}
_ALIAS = "blue"
_WAIT_S = 300.0

_RECORDER = """
import json, os, boto3

_out = boto3.client("sqs")


def handler(event, context):
    _out.send_message(QueueUrl=os.environ["SINK"], MessageBody=json.dumps(
        {"marker": event.get("marker"), "version": context.function_version}))
    return {"ok": True}
"""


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


def _queue(ctx, sqs) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-uqal-")
    url = sqs.create_queue(QueueName=name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"queue URL has an unexpected shape: {url!r}")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"queue ARN has an unexpected shape: {arn!r}")
    return url, arn


def _role(ctx, iam, service: str, document: dict) -> tuple[str, str]:
    """A role ``service`` may assume with ``document`` as its inline policy; returns (name, ARN)."""
    name = ctx.unique_name("sim2real-xsvc-uqal-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected shape: {arn!r}")
    iam.put_role_policy(RoleName=name, PolicyName="scoped", PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="scoped"),
                             "NoSuchEntity"))
    return name, arn


def _drain_until(sqs, url: str, found, budget_s: float, what: str) -> list[dict]:
    """Messages received on ``url`` until ``found(messages)``; raises naming ``what`` on timeout."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
                                     MessageAttributeNames=["All"]).get("Messages", []):
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if found(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen in {budget_s}s; received {[m['Body'] for m in got]!r}")


def _markers(messages: list[dict]) -> set:
    return {json.loads(m["Body"]).get("marker") for m in messages}


def _reports(messages: list[dict]) -> set:
    """(marker, version) pairs the recorder sent."""
    return {(json.loads(m["Body"]).get("marker"), json.loads(m["Body"]).get("version")) for m in messages}


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
@tags("axis:rejection", "cap:c3", "cap:c4", "cap:c7", "concern:eventing", "concern:negative-classes",
      "timing:real-time")
def run(ctx) -> None:
    """A schedule role allowed lambda:InvokeFunction only on an alias ARN lets the lambda:invoke
    universal target run with that Qualifier, while the unqualified invoke dead-letters with Lambda's
    AccessDeniedException until the role also allows the unqualified function ARN.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
    """
    lam = ctx.client("lambda")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    sink_url, sink_arn = _queue(ctx, sqs)
    dlq_url, dlq_arn = _queue(ctx, sqs)

    _, fn_role = _role(ctx, iam, "lambda.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": sink_arn}]})
    fn_name = ctx.unique_name("sim2real-xsvc-uqal-")
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("recorder.py", _RECORDER)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Role=fn_role, Handler="recorder.handler",
                Code={"ZipFile": code.getvalue()}, Timeout=15, Tags=_TAG,
                Environment={"Variables": {"SINK": sink_url}})["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    m = re.fullmatch(rf"arn:([^:]+):lambda:{re.escape(ctx.region)}:{ctx.account}:function:{fn_name}", fn_arn)
    assert m, f"function ARN has an unexpected shape: {fn_arn!r}"
    partition = m.group(1)
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn_name)["Version"]
    alias_arn = lam.create_alias(FunctionName=fn_name, Name=_ALIAS, FunctionVersion=version)["AliasArn"]
    assert alias_arn == f"{fn_arn}:{_ALIAS}", f"alias ARN {alias_arn!r} is not {fn_arn!r}:{_ALIAS}"

    def scoped(resources: list[str]) -> dict:
        return {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": resources},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn}]}

    sched_role_name, sched_role = _role(ctx, iam, "scheduler.amazonaws.com", scoped([alias_arn]))

    alias_marker = ctx.unique_name("alias-")
    plain_marker = ctx.unique_name("plain-")
    requests = {
        alias_marker: {"FunctionName": fn_name, "Qualifier": _ALIAS, "InvocationType": "Event",
                       "Payload": json.dumps({"marker": alias_marker})},
        plain_marker: {"FunctionName": fn_name, "InvocationType": "Event",
                       "Payload": json.dumps({"marker": plain_marker})},
    }
    arns = {}
    for marker, request in requests.items():
        name = ctx.unique_name("sim2real-xsvc-uqal-")
        for attempt in range(10):
            try:
                arns[marker] = sch.create_schedule(
                    Name=name, ScheduleExpression="rate(1 minute)", FlexibleTimeWindow={"Mode": "OFF"},
                    Target={"Arn": _INVOKE_TARGET, "RoleArn": sched_role, "Input": json.dumps(request),
                            "RetryPolicy": {"MaximumRetryAttempts": 0},
                            "DeadLetterConfig": {"Arn": dlq_arn}})["ScheduleArn"]
                break
            except ClientError as exc:
                # The new execution role can be refused until IAM propagates it.
                if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9 \
                        or "role" not in exc.response["Error"].get("Message", "").lower():
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_teardown(lambda n=name: sch.delete_schedule(Name=n), "ResourceNotFoundException"))
        assert re.fullmatch(rf"arn:[^:]+:scheduler:{re.escape(ctx.region)}:{ctx.account}:schedule/default/"
                            rf"{re.escape(name)}", arns[marker]), (
            f"schedule ARN has an unexpected shape: {arns[marker]!r}")

    delivered = _drain_until(sqs, sink_url, lambda ms: alias_marker in _markers(ms), _WAIT_S,
                             "the alias-qualified invocation")
    assert (alias_marker, version) in _reports(delivered), (
        f"the alias-qualified invoke ran as {sorted(map(str, _reports(delivered)))!r}, expected version {version!r}")
    dead = _drain_until(
        sqs, dlq_url,
        lambda ms: any((x.get("MessageAttributes") or {}).get("SCHEDULE_ARN", {}).get("StringValue")
                       == arns[plain_marker] for x in ms),
        _WAIT_S, "the unqualified invocation's dead letter")
    letters = [{k: v.get("StringValue") for k, v in (x.get("MessageAttributes") or {}).items()} for x in dead]
    assert {a.get("SCHEDULE_ARN") for a in letters} == {arns[plain_marker]}, (
        f"dead letters came from {sorted(str(a.get('SCHEDULE_ARN')) for a in letters)!r}, "
        f"only the unqualified schedule expected")
    head = f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{sched_role_name}/"
    tail = (f" is not authorized to perform: lambda:InvokeFunction on resource: {fn_arn} because no "
            "identity-based policy allows the lambda:InvokeFunction action")
    for a in letters:
        message = a.get("ERROR_MESSAGE") or ""
        assert a.get("ERROR_CODE") == "AccessDeniedException" and message.startswith(head) \
            and message.endswith(tail), (
            f"dead letter carries ERROR_CODE {a.get('ERROR_CODE')!r}, ERROR_MESSAGE {message!r}")
    # A later alias delivery, received after the dead letter, bounds the unqualified one's absence.
    later = _drain_until(sqs, sink_url, lambda ms: alias_marker in _markers(ms), _WAIT_S,
                         "an alias-qualified invocation after the dead letter")
    assert plain_marker not in _markers(delivered + later), (
        "the unqualified invoke reached the function while denied")

    iam.put_role_policy(RoleName=sched_role_name, PolicyName="scoped",
                        PolicyDocument=json.dumps(scoped([alias_arn, fn_arn])))
    after = _drain_until(sqs, sink_url, lambda ms: plain_marker in _markers(ms), _WAIT_S,
                         "the unqualified invocation once its ARN is allowed")
    ran = _reports(after)
    assert (plain_marker, "$LATEST") in ran, f"the allowed unqualified invoke ran as {sorted(ran)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
