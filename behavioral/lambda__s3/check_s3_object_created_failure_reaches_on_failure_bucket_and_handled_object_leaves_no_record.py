"""s3-object-created-failure-reaches-on-failure-bucket-and-handled-object-leaves-no-record."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-object-created-failure-reaches-on-failure-bucket-and-handled-object-leaves-no-record"
GROUP = "async-failure-destination"
SERVICES = ["lambda", "s3"]

RECORD_WAIT_S = 420.0
SETUP_WAIT_S = 90.0

_HANDLER = '''
import os
import uuid

import boto3

_s3 = boto3.client("s3")


def handler(event, context):
    sink = os.environ["SINK_BUCKET"]
    if event.get("warmup"):
        _s3.put_object(Bucket=sink, Key="attempts/warmup/" + uuid.uuid4().hex, Body=b"")
        return {"warm": True}
    for record in event.get("Records", []):
        key = record["s3"]["object"]["key"]
        _s3.put_object(Bucket=sink, Key="attempts/" + key + "/" + uuid.uuid4().hex, Body=b"")
        if key.startswith("in/fail-"):
            raise RuntimeError("cannot process " + key)
    return {"handled": True}
'''


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's bound: cap_s, kept under the runner's remaining time so it fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, name: str) -> None:
    args = {"Bucket": name}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _empty_and_delete_bucket(s3, name: str) -> None:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=name)
    for page in pages:
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=name)


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _delete_function_and_wait(ctx, lam, fn: str) -> None:
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + _budget_s(ctx, 40.0)
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {fn} still readable after its delete")
        time.sleep(1.0)


def _retry_on_role_propagation(fn, what: str):
    """Call ``fn`` until a just-created execution role is usable, at most 10 attempts with backoff."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never accepted the execution role")


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _poll_keys(ctx, s3, bucket: str, prefix: str, cap_s: float, what: str) -> list[str]:
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        found = _keys(s3, bucket, prefix)
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"no object under {prefix!r} after {cap_s:.0f}s: {what}")
        time.sleep(2.0)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An S3 object-created event whose function throws is retried once, then lands as a
    RetriesExhausted invocation record in the function's on-failure bucket; a handled one never does.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    source = ctx.unique_name("sim2real-xsvc-src-").lower()[:63]
    sink = ctx.unique_name("sim2real-xsvc-dst-").lower()[:63]
    fn = ctx.unique_name("sim2real-xsvc-fail-")[:64]
    role = ctx.unique_name("sim2real-xsvc-role-")[:64]
    tagset = {"TagSet": [{"Key": "sim2real", "Value": CHECK[:200]}]}

    _make_bucket(ctx, s3, sink)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, sink), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=sink, Tagging=tagset)

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "xsvc"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    sink_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{sink}", f"arn:aws:s3:::{sink}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="sink-write",
                        PolicyDocument=json.dumps(sink_policy))

    fn_arn = _retry_on_role_propagation(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
            Code={"ZipFile": _zip_bytes()}, Timeout=20, MemorySize=128,
            Environment={"Variables": {"SINK_BUCKET": sink}},
            Tags={"sim2real": "xsvc"},
        )["FunctionArn"],
        "CreateFunction",
    )
    ctx.on_cleanup(_teardown(lambda: _delete_function_and_wait(ctx, lam, fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": int(SETUP_WAIT_S / 2)})

    # The execution role's write grant must be live before any S3 event, or a handled object
    # would fail on AccessDenied and be retried into the destination too.
    deadline = time.monotonic() + _budget_s(ctx, SETUP_WAIT_S)
    while True:
        warm = lam.invoke(FunctionName=fn, Payload=json.dumps({"warmup": True}).encode())
        if "FunctionError" not in warm:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"warm-up invoke kept failing: {warm['Payload'].read()!r}")
        time.sleep(2.0)

    _retry_on_role_propagation(
        lambda: lam.put_function_event_invoke_config(
            FunctionName=fn, MaximumRetryAttempts=1,
            DestinationConfig={"OnFailure": {"Destination": f"arn:aws:s3:::{sink}"}},
        ),
        "PutFunctionEventInvokeConfig",
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    invoke_cfg = lam.get_function_event_invoke_config(FunctionName=fn)
    assert invoke_cfg["DestinationConfig"]["OnFailure"]["Destination"] == f"arn:aws:s3:::{sink}", (
        f"on-failure destination read back as {invoke_cfg['DestinationConfig']!r}"
    )

    _make_bucket(ctx, s3, source)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, source), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=source, Tagging=tagset)

    lam.add_permission(
        FunctionName=fn, StatementId="s3-object-created", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=f"arn:aws:s3:::{source}",
        SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="s3-object-created"),
        "ResourceNotFoundException"))

    s3.put_bucket_notification_configuration(
        Bucket=source,
        NotificationConfiguration={"LambdaFunctionConfigurations": [{
            "Id": "created-under-in",
            "LambdaFunctionArn": fn_arn,
            "Events": ["s3:ObjectCreated:*"],
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "in/"}]}},
        }]},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=source, NotificationConfiguration={}),
        "NoSuchBucket"))

    tag = uuid.uuid4().hex[:12]
    ok_key = f"in/ok-{tag}.txt"
    fail_key = f"in/fail-{tag}.txt"
    fail_body = b"payload that the handler refuses"
    day_before = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    s3.put_object(Bucket=source, Key=ok_key, Body=b"payload that the handler accepts")
    s3.put_object(Bucket=source, Key=fail_key, Body=fail_body)

    ok_attempts = _poll_keys(ctx, s3, sink, f"attempts/{ok_key}/", SETUP_WAIT_S,
                             "the handled object never reached the function")
    record_prefix = f"aws/lambda/async/{fn}/"
    records = _poll_keys(ctx, s3, sink, record_prefix, RECORD_WAIT_S,
                         "no invocation record for the failing object")
    day_after = datetime.now(timezone.utc).strftime("%Y/%m/%d")

    shape = re.compile(
        re.escape(record_prefix)
        + r"(\d{4}/\d{2}/\d{2})/(\d{4})-(\d{2})-(\d{2})T\d{2}\.\d{2}\.\d{2}-[0-9a-fA-F-]{36}$"
    )
    docs = {}
    for key in records:
        m = shape.match(key)
        assert m, f"invocation record key {key!r} does not follow <prefix>YYYY/MM/DD/<timestamp>-<uuid>"
        assert m.group(1) == "/".join(m.group(2, 3, 4)), (
            f"record key {key!r}: date folder {m.group(1)!r} disagrees with its timestamp"
        )
        assert m.group(1) in (day_before, day_after), (
            f"record key {key!r} dated {m.group(1)!r}, not the run day {day_before!r}/{day_after!r}"
        )
        docs[key] = json.loads(s3.get_object(Bucket=sink, Key=key)["Body"].read())

    def payload_key(doc) -> str:
        return doc["requestPayload"]["Records"][0]["s3"]["object"]["key"]

    for_fail = [d for d in docs.values() if payload_key(d) == fail_key]
    assert for_fail, f"records name keys {sorted(payload_key(d) for d in docs.values())!r}, not {fail_key!r}"
    doc = for_fail[0]

    ctx_part = doc["requestContext"]
    assert ctx_part["condition"] == "RetriesExhausted", f"condition was {ctx_part['condition']!r}"
    assert ctx_part["approximateInvokeCount"] == 2, (
        f"approximateInvokeCount {ctx_part['approximateInvokeCount']!r}, expected 2 for one retry"
    )
    assert ctx_part["functionArn"] == f"{fn_arn}:$LATEST", (
        f"record functionArn has shape {ctx_part['functionArn'].split(':')[-2:]!r}, "
        "expected the function's own ARN qualified with $LATEST"
    )

    event = doc["requestPayload"]["Records"][0]
    assert event["eventSource"] == "aws:s3", f"eventSource was {event['eventSource']!r}"
    assert event["eventName"] == "ObjectCreated:Put", f"eventName was {event['eventName']!r}"
    assert event["s3"]["bucket"]["name"] == source, "record names a bucket other than the source"
    assert event["s3"]["object"]["size"] == len(fail_body), (
        f"object size {event['s3']['object']['size']!r}, expected {len(fail_body)}"
    )

    resp_ctx = doc["responseContext"]
    assert resp_ctx["functionError"] == "Unhandled", f"functionError {resp_ctx['functionError']!r}"
    assert resp_ctx["executedVersion"] == "$LATEST", f"executedVersion {resp_ctx['executedVersion']!r}"
    assert resp_ctx["statusCode"] == 200, f"statusCode {resp_ctx['statusCode']!r}"
    resp = doc["responsePayload"]
    assert (resp["errorType"], resp["errorMessage"]) == ("RuntimeError", f"cannot process {fail_key}"), (
        f"responsePayload error was {(resp.get('errorType'), resp.get('errorMessage'))!r}"
    )

    fail_attempts = _keys(s3, sink, f"attempts/{fail_key}/")
    assert len(fail_attempts) >= 2, (
        f"the failing object ran the handler {len(fail_attempts)} time(s), expected the first "
        "attempt and its retry"
    )

    # The handled object reached the function before the failing one, so its record, had one been
    # written, would precede the failing one that took a whole retry to arrive.
    assert len(ok_attempts) >= 1, f"handled object attempts: {ok_attempts!r}"
    final = [json.loads(s3.get_object(Bucket=sink, Key=k)["Body"].read())
             for k in _keys(s3, sink, record_prefix)]
    stray = [payload_key(d) for d in final if payload_key(d) != fail_key]
    assert stray == [], f"on-failure bucket holds records for handled objects: {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
