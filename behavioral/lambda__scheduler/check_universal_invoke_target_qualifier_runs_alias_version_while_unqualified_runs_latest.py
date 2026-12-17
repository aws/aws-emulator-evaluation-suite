"""universal-invoke-target-qualifier-runs-alias-version-while-unqualified-runs-latest."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "universal-invoke-target-qualifier-runs-alias-version-while-unqualified-runs-latest"
GROUP = "universal-target"
SERVICES = ["lambda", "scheduler"]

_INVOKE_TARGET = "arn:aws:scheduler:::aws-sdk:lambda:invoke"
_TAG = {"sim2real": "universal-invoke-qualifier"}
_ALIAS = "live"
_DELIVERY_BUDGET_S = 240.0

_HANDLER = """
import json, os, boto3

_queue = boto3.client("sqs")


def handler(event, context):
    _queue.send_message(QueueUrl=os.environ["REPORT_URL"], MessageBody=json.dumps({
        "marker": event.get("marker"),
        "version": context.function_version,
        "stage": os.environ["STAGE"],
    }))
    return {"seen": event.get("marker")}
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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _role(ctx, iam, service: str, statements: list[dict]) -> str:
    """A role trusted by ``service`` carrying ``statements`` inline; deleted in cleanup."""
    name = ctx.unique_name("sim2real-xsvc-uinv-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected shape: {arn!r}")
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _collect(sqs, url: str, want: set[str], budget_s: float) -> list[dict]:
    """Reports received on ``url`` until every marker in ``want`` has arrived; raises on timeout."""
    reports: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=10).get("Messages", []):
            reports.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if want <= {r.get("marker") for r in reports}:
            return reports
        if time.monotonic() > deadline:
            raise AssertionError(f"markers {sorted(want)!r} not all reported in {budget_s}s: {reports!r}")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """The universal target arn:aws:scheduler:::aws-sdk:lambda:invoke passes its Input as the Invoke
    request: a Qualifier naming an alias runs the alias's published version and configuration,
    while the same function unqualified runs $LATEST.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    lam = ctx.client("lambda")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    report_name = ctx.unique_name("sim2real-xsvc-uinv-")
    report_url = sqs.create_queue(QueueName=report_name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=report_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(report_name)}", report_url), (
        f"queue URL has an unexpected shape: {report_url!r}")
    report_arn = sqs.get_queue_attributes(QueueUrl=report_url,
                                          AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(report_name)}",
                        report_arn), f"queue ARN has an unexpected shape: {report_arn!r}"

    fn_role = _role(ctx, iam, "lambda.amazonaws.com",
                    [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": report_arn}])
    fn_name = ctx.unique_name("sim2real-xsvc-uinv-")
    for attempt in range(10):
        try:
            fn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Role=fn_role, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=15, Tags=_TAG,
                Environment={"Variables": {"REPORT_URL": report_url, "STAGE": "first"}})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    fn_arn = fn["FunctionArn"]
    assert re.fullmatch(rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{fn_name}",
                        fn_arn), f"function ARN has an unexpected shape: {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    version = lam.publish_version(FunctionName=fn_name)["Version"]
    assert version == "1", f"the first published version is {version!r}, expected '1'"
    lam.create_alias(FunctionName=fn_name, Name=_ALIAS, FunctionVersion=version)
    lam.update_function_configuration(
        FunctionName=fn_name, Environment={"Variables": {"REPORT_URL": report_url, "STAGE": "second"}})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn_name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    alias = lam.get_alias(FunctionName=fn_name, Name=_ALIAS)
    assert alias["FunctionVersion"] == "1", f"alias points at {alias['FunctionVersion']!r}, expected '1'"

    sched_role = _role(ctx, iam, "scheduler.amazonaws.com", [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [fn_arn, f"{fn_arn}:*"]}])

    qualified_marker = ctx.unique_name("qualified-")
    plain_marker = ctx.unique_name("unqualified-")
    inputs = {
        qualified_marker: {"FunctionName": fn_name, "Qualifier": _ALIAS, "InvocationType": "Event",
                           "Payload": json.dumps({"marker": qualified_marker})},
        plain_marker: {"FunctionName": fn_arn, "InvocationType": "Event",
                       "Payload": json.dumps({"marker": plain_marker})},
    }
    for marker, request in inputs.items():
        name = ctx.unique_name("sim2real-xsvc-uinv-")
        # The new execution role can be refused until IAM propagates it.
        for attempt in range(10):
            try:
                sch.create_schedule(
                    Name=name, ScheduleExpression="rate(1 minute)", FlexibleTimeWindow={"Mode": "OFF"},
                    Target={"Arn": _INVOKE_TARGET, "RoleArn": sched_role, "Input": json.dumps(request),
                            "RetryPolicy": {"MaximumRetryAttempts": 0}})
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9 \
                        or "role" not in exc.response["Error"].get("Message", "").lower():
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_teardown(lambda n=name: sch.delete_schedule(Name=n), "ResourceNotFoundException"))
        stored = json.loads(sch.get_schedule(Name=name)["Target"]["Input"])
        assert stored == request, f"schedule stored Input {stored!r}, sent {request!r}"

    reports = _collect(sqs, report_url, set(inputs), _DELIVERY_BUDGET_S)
    by_marker: dict[str, set] = {}
    for r in reports:
        by_marker.setdefault(r.get("marker"), set()).add((r.get("version"), r.get("stage")))
    assert set(by_marker) == set(inputs), f"reports carried markers {sorted(map(str, by_marker))!r}"
    assert by_marker[qualified_marker] == {("1", "first")}, (
        f"the alias-qualified invoke ran {by_marker[qualified_marker]!r}, expected version 1 / first")
    assert by_marker[plain_marker] == {("$LATEST", "second")}, (
        f"the unqualified invoke ran {by_marker[plain_marker]!r}, expected $LATEST / second")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
