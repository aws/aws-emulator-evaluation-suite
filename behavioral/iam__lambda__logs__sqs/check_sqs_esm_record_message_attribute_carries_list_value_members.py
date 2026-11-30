"""sqs-esm-record-message-attribute-carries-list-value-members."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-record-message-attribute-carries-list-value-members"
GROUP = "esm-sqs"
SERVICES = ['iam', 'lambda', 'logs', 'sqs']


_HANDLER = """import json
def handler(event, context):
    print("ATTRS " + json.dumps(event["Records"][0]["messageAttributes"], sort_keys=True))
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A String message attribute reaches an SQS-triggered handler as the documented record entry:
    dataType, stringValue and the empty stringListValues and binaryListValues lists.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-sqsattr-")
    role = _role(ctx, iam, "sim2real-sqsattr-", ["sqs:ReceiveMessage", "sqs:DeleteMessage",
                 "sqs:GetQueueAttributes", "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-sqsattr-"))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role,
                     Timeout=10, Code={"ZipFile": _zip({"index.py": _HANDLER})})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(lam, fn)
    uuid = lam.create_event_source_mapping(FunctionName=fn, EventSourceArn=arn, BatchSize=1)["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))
    _poll(lambda: lam.get_event_source_mapping(UUID=uuid)["State"], lambda s: s == "Enabled",
          timeout_s=120, what="mapping Enabled")

    sqs.send_message(QueueUrl=url, MessageBody="hello",
                     MessageAttributes={"myAttribute": {"DataType": "String", "StringValue": "myValue"}})
    line = _poll(lambda: _attr_line(logs, f"/aws/lambda/{fn}"), bool, timeout_s=120, interval_s=5,
                 what="the handler's ATTRS log line")
    attrs = json.loads(line.split(" ", 1)[1])
    want = {"myAttribute": {"binaryListValues": [], "dataType": "String", "stringListValues": [],
                            "stringValue": "myValue"}}
    assert attrs == want, f"record messageAttributes {attrs!r}, expected {want!r}"


def _attr_line(logs, group: str) -> str | None:
    try:
        events = logs.filter_log_events(logGroupName=group, filterPattern='"ATTRS"')["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return events[0]["message"].strip() if events else None


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_mapping(lam, uuid: str, *, timeout_s: float = 120.0) -> None:
    """Delete the mapping and wait until Lambda no longer knows it, so its pollers are gone."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"mapping {uuid} still {state} {timeout_s}s after delete")
        time.sleep(3)


def _poll(probe, done, *, timeout_s: float, interval_s: float = 3.0, what: str = "condition"):
    """probe() until done(result); returns the result and raises at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _role(ctx, iam, prefix: str, actions: list) -> str:
    """An execution role Lambda can assume, allowed ``actions``; deleted at cleanup."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
        "Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, body in files.items():
            z.writestr(path, body)
    return buf.getvalue()


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "cannot be assumed" not in msg or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _wait_active(lam, fn: str) -> None:
    _poll(lambda: lam.get_function_configuration(FunctionName=fn),
          lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
          timeout_s=120, interval_s=2, what=f"{fn} Active")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
