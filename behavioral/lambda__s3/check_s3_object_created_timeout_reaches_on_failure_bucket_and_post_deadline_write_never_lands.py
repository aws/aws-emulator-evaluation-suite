"""s3-object-created-timeout-reaches-on-failure-bucket-and-post-deadline-write-never-lands."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-object-created-timeout-reaches-on-failure-bucket-and-post-deadline-write-never-lands"
GROUP = "async-failure-destination"
SERVICES = ["lambda", "s3"]

TIMEOUT_S = 3
STALL_S = 12
RECORD_WAIT_S = 240.0
SETUP_WAIT_S = 90.0

_CODE = '''
import os
import time
import uuid

import boto3

_client = boto3.client("s3")


def handler(event, context):
    out = os.environ["RECORD_BUCKET"]
    if event.get("probe"):
        _client.put_object(Bucket=out, Key="probe/" + uuid.uuid4().hex, Body=b"")
        return {"probe": True}
    for rec in event["Records"]:
        key = rec["s3"]["object"]["key"]
        _client.put_object(Bucket=out, Key="began/" + key + "/" + uuid.uuid4().hex, Body=b"")
        if key.startswith("in/slow-"):
            time.sleep(int(os.environ["STALL_S"]))
        _client.put_object(Bucket=out, Key="ended/" + key + "/" + uuid.uuid4().hex, Body=b"")
    return {"handled": len(event["Records"])}
'''


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _CODE)
    return buf.getvalue()


def _cap(ctx, want_s: float) -> float:
    """``want_s``, shortened so the wait ends before the runner's own budget does."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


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


def _new_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _drop_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=name, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=name)


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _drop_function(ctx, lam, name: str) -> None:
    lam.delete_function(FunctionName=name)
    until = time.monotonic() + _cap(ctx, 60.0)
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"function {name} is still readable after its delete")
        time.sleep(2.0)


def _until_accepted(call, code: str):
    """Repeat ``call`` while it answers ``code``, the not-yet-propagated refusal; 10 tries at most."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"still refused with {code} after 10 attempts")


def _listing(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _wait_for(ctx, read, want_s: float, what: str):
    until = time.monotonic() + _cap(ctx, want_s)
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > until:
            raise AssertionError(f"nothing after {want_s:.0f}s: {what}")
        time.sleep(2.0)


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An S3 object-created event whose function runs past its timeout is retried, then recorded as
    RetriesExhausted with the timeout message in the on-failure bucket; the killed run never resumes.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    records_bucket = ctx.unique_name("sim2real-xsvc-rec-").lower()[:63]
    source_bucket = ctx.unique_name("sim2real-xsvc-in-").lower()[:63]
    fn = ctx.unique_name("sim2real-xsvc-stall-")[:64]
    role = ctx.unique_name("sim2real-xsvc-stall-role-")[:64]
    bucket_tags = {"TagSet": [{"Key": "sim2real", "Value": "xsvc"}]}

    _new_bucket(ctx, s3, records_bucket)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, records_bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=records_bucket, Tagging=bucket_tags)

    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": "xsvc"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="records-bucket-write",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{records_bucket}",
                             f"arn:aws:s3:::{records_bucket}/*"],
            }],
        }),
    )

    fn_arn = _until_accepted(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
            Code={"ZipFile": _package()}, Timeout=TIMEOUT_S, MemorySize=128,
            Environment={"Variables": {"RECORD_BUCKET": records_bucket,
                                       "STALL_S": str(STALL_S)}},
            Tags={"sim2real": "xsvc"},
        )["FunctionArn"],
        "InvalidParameterValueException",
    )
    ctx.on_cleanup(_teardown(lambda: _drop_function(ctx, lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": int(SETUP_WAIT_S / 2)})

    # The role's bucket grant must be usable before any S3 event arrives; otherwise the quick
    # object would fail on AccessDenied rather than succeed.
    until = time.monotonic() + _cap(ctx, SETUP_WAIT_S)
    while True:
        probe = lam.invoke(FunctionName=fn, Payload=json.dumps({"probe": True}).encode())
        probe_body = probe["Payload"].read()
        if "FunctionError" not in probe:
            break
        if time.monotonic() > until:
            raise AssertionError(f"probe invoke kept failing: {probe_body!r}")
        time.sleep(2.0)

    _until_accepted(
        lambda: lam.put_function_event_invoke_config(
            FunctionName=fn, MaximumRetryAttempts=1,
            DestinationConfig={"OnFailure": {"Destination": f"arn:aws:s3:::{records_bucket}"}},
        ),
        "InvalidParameterValueException",
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))

    _new_bucket(ctx, s3, source_bucket)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, source_bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=source_bucket, Tagging=bucket_tags)

    lam.add_permission(
        FunctionName=fn, StatementId="allow-source-bucket", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=f"arn:aws:s3:::{source_bucket}",
        SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="allow-source-bucket"),
        "ResourceNotFoundException"))

    _until_accepted(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=source_bucket,
            NotificationConfiguration={"LambdaFunctionConfigurations": [{
                "Id": "objects-under-in",
                "LambdaFunctionArn": fn_arn,
                "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "in/"}]}},
            }]},
        ),
        "InvalidArgument",
    )
    ctx.on_cleanup(_teardown(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=source_bucket, NotificationConfiguration={}),
        "NoSuchBucket"))

    run_id = uuid.uuid4().hex[:10]
    quick_key = f"in/quick-{run_id}.txt"
    slow_key = f"in/slow-{run_id}.txt"
    slow_body = b"content whose handler stalls past its timeout"
    s3.put_object(Bucket=source_bucket, Key=quick_key, Body=b"content handled at once")
    s3.put_object(Bucket=source_bucket, Key=slow_key, Body=slow_body)

    # Control: the same handler completes and writes its end marker when it is not stalled.
    _wait_for(ctx, lambda: _listing(s3, records_bucket, f"ended/{quick_key}/"), SETUP_WAIT_S,
              "the quick object's handler never wrote its end marker")

    record_prefix = f"aws/lambda/async/{fn}/"

    def slow_records() -> list[dict]:
        found = []
        for key in _listing(s3, records_bucket, record_prefix):
            doc = json.loads(s3.get_object(Bucket=records_bucket, Key=key)["Body"].read())
            if doc["requestPayload"]["Records"][0]["s3"]["object"]["key"] == slow_key:
                found.append(doc)
        return found

    found = _wait_for(ctx, slow_records, RECORD_WAIT_S,
                      "no on-failure record for the object whose handler timed out")
    doc = found[0]

    req = doc["requestContext"]
    assert req["condition"] == "RetriesExhausted", f"condition was {req['condition']!r}"
    assert req["approximateInvokeCount"] == 2, (
        f"approximateInvokeCount was {req['approximateInvokeCount']!r}, want 2 for one retry"
    )
    assert req["functionArn"] == f"{fn_arn}:$LATEST", (
        "record functionArn is not the function's ARN qualified with $LATEST"
    )
    event = doc["requestPayload"]["Records"][0]
    got_event = (event["eventSource"], event["eventName"], event["s3"]["bucket"]["name"] == source_bucket,
                 event["s3"]["object"]["size"])
    assert got_event == ("aws:s3", "ObjectCreated:Put", True, len(slow_body)), (
        f"(eventSource, eventName, names source bucket, size) was {got_event!r}"
    )
    resp_ctx = doc["responseContext"]
    got_resp = (resp_ctx["statusCode"], resp_ctx["executedVersion"], resp_ctx["functionError"])
    assert got_resp == (200, "$LATEST", "Unhandled"), (
        f"(statusCode, executedVersion, functionError) was {got_resp!r}"
    )
    want_payload = {
        "errorType": "Sandbox.Timedout",
        "errorMessage": f"RequestId: {req['requestId']} Error: Task timed out after "
                        f"{TIMEOUT_S}.00 seconds",
    }
    assert doc["responsePayload"] == want_payload, (
        f"responsePayload was {doc['responsePayload']!r}, want {want_payload!r}"
    )

    began = _listing(s3, records_bucket, f"began/{slow_key}/")
    assert len(began) >= 2, (
        f"the timed-out object started its handler {len(began)} time(s), want the attempt and its retry"
    )

    # Hold past a whole stall after the record: a run that outlived its timeout would end by then.
    ended: list[str] = []
    hold_until = time.monotonic() + 2 * STALL_S
    while time.monotonic() < hold_until:
        ended = _listing(s3, records_bucket, f"ended/{slow_key}/")
        if ended:
            break
        time.sleep(2.0)
    assert ended == [], f"a timed-out run went on to write {len(ended)} end marker(s)"

    quick_records = []
    for key in _listing(s3, records_bucket, record_prefix):
        body = json.loads(s3.get_object(Bucket=records_bucket, Key=key)["Body"].read())
        if body["requestPayload"]["Records"][0]["s3"]["object"]["key"] == quick_key:
            quick_records.append(key)
    assert quick_records == [], (
        f"{len(quick_records)} on-failure record(s) name the object that was handled"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
