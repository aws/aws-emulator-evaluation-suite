"""lambda-record-carries-typed-attributes-and-the-topics-signature-version."""
from __future__ import annotations

import base64
import io
import json
import time
import urllib.parse
import zipfile
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-record-carries-typed-attributes-and-the-topics-signature-version"
GROUP = "lambda-subscription"
SERVICES = ["lambda", "sns"]

_NAME_PREFIX = "sim2real-xsvc-snsmeta-"
_MARK = "SNSREC "
_BLOB = bytes([0, 1, 127, 128, 254, 255])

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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda subscriber gets one aws:sns record per publish naming its subscription, topic and
    message id; attributes arrive as String except Binary (base64), and the record's
    SignatureVersion follows the topic's SignatureVersion attribute.
    """
    sns = ctx.client("sns")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name(_NAME_PREFIX)
    group = f"/aws/lambda/{name}"

    role_arn = _execution_role(ctx, name)
    ctx.on_cleanup(lambda: _reap_logs(logs, group))
    fn_arn = _create_function(ctx, name, role_arn)

    topic_arn = sns.create_topic(
        Name=name, Attributes={"SignatureVersion": "2"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    sig = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"].get("SignatureVersion")
    assert sig == "2", f"topic SignatureVersion reads {sig!r}, expected '2'"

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

    token = ctx.unique_name("meta-")
    body = f"payload {token} é中"
    subject = f"subject-{token}"
    attrs = {
        "colour": {"DataType": "String", "StringValue": "teal"},
        "count": {"DataType": "Number", "StringValue": "42.5"},
        "blob": {"DataType": "Binary", "BinaryValue": _BLOB},
        "sizes": {"DataType": "String.Array", "StringValue": '["s", 7, true]'},
    }
    msg_id = sns.publish(
        TopicArn=topic_arn, Message=body, Subject=subject, MessageAttributes=attrs,
    )["MessageId"]

    recs = _wait_for(lambda: _records(ctx, group, token), "the function logging the record")
    assert len(recs) == 1, f"expected one record for the publish, got {len(recs)}: {recs!r}"
    rec = recs[0]
    assert rec.get("EventSource") == "aws:sns", f"EventSource was {rec.get('EventSource')!r}"
    assert rec.get("EventVersion") == "1.0", f"EventVersion was {rec.get('EventVersion')!r}"
    assert rec.get("EventSubscriptionArn") == sub_arn, (
        "EventSubscriptionArn does not name the subscription Subscribe returned "
        f"(same value: {rec.get('EventSubscriptionArn') == sub_arn})"
    )
    note = rec["Sns"]
    assert note.get("Type") == "Notification", f"Sns.Type was {note.get('Type')!r}"
    assert note.get("MessageId") == msg_id, "Sns.MessageId differs from the id Publish returned"
    assert note.get("TopicArn") == topic_arn, "Sns.TopicArn differs from the publishing topic"
    assert note.get("Subject") == subject, f"Sns.Subject was {note.get('Subject')!r}"
    assert note.get("Message") == body, f"Sns.Message was {note.get('Message')!r}, sent {body!r}"
    assert note.get("SignatureVersion") == "2", (
        f"record SignatureVersion was {note.get('SignatureVersion')!r}, topic is set to '2'"
    )
    signature = base64.b64decode(note.get("Signature", ""), validate=True)
    assert signature, "record Signature is empty"
    stamp = note.get("Timestamp", "")
    datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")

    want_attrs = {
        "colour": {"Type": "String", "Value": "teal"},
        # The Lambda record keeps only Binary distinct; Number and String.Array arrive as String.
        "count": {"Type": "String", "Value": "42.5"},
        "blob": {"Type": "Binary", "Value": base64.b64encode(_BLOB).decode()},
        "sizes": {"Type": "String", "Value": '["s", 7, true]'},
    }
    assert note.get("MessageAttributes") == want_attrs, (
        f"MessageAttributes were {note.get('MessageAttributes')!r}, expected {want_attrs!r}"
    )

    unsub = urllib.parse.urlsplit(note.get("UnsubscribeUrl", ""))
    query = urllib.parse.parse_qs(unsub.query)
    assert query.get("Action") == ["Unsubscribe"], f"UnsubscribeUrl query was {query!r}"
    assert query.get("SubscriptionArn") == [sub_arn], (
        "UnsubscribeUrl does not carry the record's own subscription"
    )
    cert_path = urllib.parse.urlsplit(note.get("SigningCertUrl", "")).path
    assert cert_path.endswith(".pem"), f"SigningCertUrl path was {cert_path!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
