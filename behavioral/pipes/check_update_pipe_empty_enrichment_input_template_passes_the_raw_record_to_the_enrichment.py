"""update-pipe-empty-enrichment-input-template-passes-the-raw-record-to-the-enrichment."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-empty-enrichment-input-template-passes-the-raw-record-to-the-enrichment"
GROUP = "data-plane"
SERVICES = ["pipes"]

_TAG = {"sim2real": "enrichment-template-removal"}

# The enrichment hands back exactly the batch it was given, so the target sees what it received.
_ECHO_SOURCE = "def handler(event, context):\n    return event\n"

_TEMPLATE = '{"shaped": <$.body.token>, "via": "enrichment-template"}'


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _make_queue(ctx, sqs) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-pet-q-"), tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:sim2real-pet-q-.+", arn), (
        f"queue ARN has an unexpected form: {arn!r}"
    )
    return url, arn


def _delete_role(iam, name: str, policy: str | None) -> None:
    if policy:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    iam.delete_role(RoleName=name)


def _make_role(ctx, iam, service: str, policy_doc: dict | None) -> str:
    name = ctx.unique_name("sim2real-pet-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected form: {arn!r}"
    )
    policy = "inline-access" if policy_doc else None
    ctx.on_cleanup(_teardown(lambda n=name, p=policy: _delete_role(iam, n, p), "NoSuchEntity"))
    if policy_doc:
        iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=json.dumps(policy_doc))
    return arn


def _zip_echo() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _ECHO_SOURCE)
    return buf.getvalue()


def _make_function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-pet-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _zip_echo()
    fn_arn = None
    # A freshly created execution role takes a moment before Lambda may assume it.
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": code}, Timeout=10, MemorySize=128, Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    assert re.fullmatch(rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}",
                        fn_arn), f"function ARN has an unexpected form: {fn_arn!r}"
    return fn_arn


def _settle(pipes, name: str, want: str, budget_s: float = 240.0) -> dict:
    """Poll DescribePipe until CurrentState reaches ``want``; a failed state raises."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        state = desc["CurrentState"]
        if state == want:
            return desc
        if state.endswith("_FAILED"):
            raise AssertionError(f"pipe reached {state!r} instead of {want!r}: {desc.get('StateReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {state!r} after {budget_s}s, wanted {want!r}")
        time.sleep(2.0)


def _drop_pipe(pipes, name: str) -> None:
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        return
    deadline = time.monotonic() + 180.0
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name!r} still present 180s after DeletePipe")
        time.sleep(2.0)


def _await_body(sqs, url: str, token: str, budget_s: float = 180.0) -> dict:
    """Receive from ``url`` until a message whose body mentions ``token`` arrives; return it parsed."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
        for m in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if token in m["Body"]:
                return json.loads(m["Body"])
    raise AssertionError(f"no message carrying the run token reached the target within {budget_s}s")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipe with an empty EnrichmentParameters.InputTemplate removes the template: the
    enrichment then receives the unshaped source record instead of the rendered template.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeEnrichmentParameters.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-input-transformation.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")

    source_url, source_arn = _make_queue(ctx, sqs)
    target_url, target_arn = _make_queue(ctx, sqs)
    fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", None)
    fn_arn = _make_function(ctx, lam, logs, fn_role)
    pipe_role = _make_role(ctx, iam, "pipes.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": target_arn},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        ],
    })
    # fixed-wait: IAM exposes no signal for when the new role's policy is in effect.
    time.sleep(10)

    name = ctx.unique_name("sim2real-pet-")
    create_kwargs = dict(
        Name=name, RoleArn=pipe_role, Source=source_arn, Target=target_arn,
        Enrichment=fn_arn, EnrichmentParameters={"InputTemplate": _TEMPLATE},
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        DesiredState="RUNNING", Tags=_TAG,
    )
    for attempt in range(6):
        try:
            pipes.create_pipe(**create_kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(lambda n=name: _drop_pipe(pipes, n))
    desc = _settle(pipes, name, "RUNNING")
    assert desc["EnrichmentParameters"]["InputTemplate"] == _TEMPLATE, (
        f"stored enrichment template differs: {desc['EnrichmentParameters']!r}"
    )

    first = uuid.uuid4().hex
    sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"token": first}))
    shaped = _await_body(sqs, target_url, first)
    assert shaped == {"shaped": first, "via": "enrichment-template"}, (
        f"with the template set the enrichment should see only the rendered template; target got {shaped!r}"
    )

    pipes.update_pipe(Name=name, RoleArn=pipe_role, EnrichmentParameters={"InputTemplate": ""})
    after = _settle(pipes, name, "RUNNING")
    assert after["Enrichment"] == fn_arn, f"enrichment changed on update: {after.get('Enrichment')!r}"
    assert "InputTemplate" not in after.get("EnrichmentParameters", {}), (
        f"an empty InputTemplate should remove the template; DescribePipe shows {after.get('EnrichmentParameters')!r}"
    )

    second = uuid.uuid4().hex
    body = json.dumps({"token": second})
    sqs.send_message(QueueUrl=source_url, MessageBody=body)
    raw = _await_body(sqs, target_url, second)
    assert "shaped" not in raw and "via" not in raw, f"the removed template still shaped the record: {raw!r}"
    assert raw.get("body") == body, f"enrichment should receive the record's original body {body!r}; got {raw!r}"
    assert raw.get("eventSource") == "aws:sqs", f"record eventSource: {raw.get('eventSource')!r}"
    assert raw.get("eventSourceARN") == source_arn, (
        f"record eventSourceARN does not name the source queue (got a value of length {len(str(raw.get('eventSourceARN')))})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
