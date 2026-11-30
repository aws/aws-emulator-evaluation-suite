"""event-source-mapping-writes-one-far-end-object-per-request-id."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-source-mapping-writes-one-far-end-object-per-request-id"
GROUP = "event-source-mapping"
SERVICES = ["ec2", "lambda", "s3", "sqs"]

#: Enabling an event source mapping, three deliveries each refused once, and the queue draining
#: once every message has been written. Declared here because it is the number that decides how
#: long the check waits — the only lever there is, and no env-var flag may stand in for it.
_PROPAGATION_DEADLINE_S = 420.0

#: Short enough that the deliberate first-delivery failure redelivers within the budget above, long
#: enough to stay comfortably over the function's own timeout.
_VISIBILITY_TIMEOUT_S = 20
_FUNCTION_TIMEOUT_S = 10


@tags("axis:happy-path", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A handler that refuses every message's first delivery still ends with exactly one analytics
    object per request id: SQS's own at-least-once redelivery recovers each one, and the recovered
    write does not accumulate past the single key its request id derives.
    """
    lam, sqs = ctx.client("lambda"), ctx.client("sqs")
    bucket = _bucket_in(ctx, ctx.region, "sim2real-scn-analytics-")
    queue_url = sqs.create_queue(
        tags={"sim2real": CHECK},
        QueueName=ctx.unique_name("sim2real-scn-q-"),
        Attributes={"VisibilityTimeout": str(_VISIBILITY_TIMEOUT_S)},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    role_arn = _lambda_role(ctx, [
        {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow",
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue_arn},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                                       "logs:CreateLogGroup"], "Resource": "*"},
    ])
    name = _function(ctx, source=_WRITER, role_arn=role_arn, Timeout=_FUNCTION_TIMEOUT_S,
                     MemorySize=256,
                     Environment={"Variables": {"ANALYTICS_S3_BUCKET": bucket,
                                                "ANALYTICS_S3_REGION": ctx.region}})

    mapping = lam.create_event_source_mapping(
        EventSourceArn=queue_arn, FunctionName=name, BatchSize=1
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_event_source_mapping(UUID=mapping["UUID"]), "ResourceNotFoundException"
    ))
    # Poll to Enabled BEFORE the first message: a mapping that is still creating polls nothing, and a
    # message sent into that window is not lost but its delivery is unbounded.
    state = _poll(
        lambda: lam.get_event_source_mapping(UUID=mapping["UUID"])["State"],
        lambda s: s in ("Enabled", "Disabled"),
        timeout_s=180.0, description=f"mapping {mapping['UUID']} reached a terminal state",
    )
    assert state == "Enabled", (
        f"the mapping reached {state!r}, not Enabled — nothing would be polled and the far-end "
        f"assertions would be about work that never started"
    )

    request_ids = [ctx.unique_name("req-") for _ in range(3)]
    expected = sorted(f"analytics/{r}.json" for r in request_ids)
    since_ms = int(time.time() * 1000) - 5_000
    _send(ctx, queue_url, request_ids)

    threw = _poll(
        lambda: _evidence(ctx, name, since_ms, "THREW "),
        lambda recs: {r["request_id"] for r in recs} >= set(request_ids),
        timeout_s=_PROPAGATION_DEADLINE_S,
        description=f"all {len(request_ids)} messages refused on their first delivery",
    )
    threw_ids = {r["request_id"] for r in threw}
    assert threw_ids >= set(request_ids), (
        f"only {len(threw_ids)} of {len(request_ids)} messages ever reached the handler at all; "
        f"missing {sorted(set(request_ids) - threw_ids)!r} — the redelivery this check proves "
        f"never had a first failure to recover from"
    )

    # cardinality first, and the poll exits on ANY key appearing rather than on the keys predicted —
    # gating on the expected set would make the membership assertion below unable to fail
    keys = _poll(
        lambda: _keys(ctx, ctx.region, bucket),
        lambda k: len(k) >= len(expected),
        timeout_s=_PROPAGATION_DEADLINE_S,
        description=f"{len(expected)} analytics objects arrived in {bucket}",
    )
    assert keys == expected, (
        f"the pipeline produced {keys!r}, expected {expected!r} — the key is derived from the message's "
        f"request_id, so a different set means a different derivation"
    )

    okay = _evidence(ctx, name, since_ms, "OKAY ")
    okay_by_id = {r["request_id"]: r for r in okay if r["request_id"] in set(request_ids)}
    stale = [r for r in okay_by_id.values() if r["rc"] <= 1]
    assert not stale, (
        f"a write happened on a delivery reporting ApproximateReceiveCount <= 1: {stale!r} — that "
        f"is a write that never needed the redelivery this check is about"
    )

    # content, once the cardinality holds
    body = json.loads(
        ctx.client("s3", region=ctx.region).get_object(Bucket=bucket, Key=expected[0])["Body"].read()
    )
    assert body["request_id"] == expected[0].removeprefix("analytics/").removesuffix(".json"), (
        f"the object at {expected[0]!r} reports request_id {body.get('request_id')!r}, which is not the "
        f"one its own key names"
    )
    assert body["status"] == "processed", (
        f"the object at {expected[0]!r} reports status {body.get('status')!r}, expected 'processed'"
    )

    # the queue must drain once every message was recovered, and the recovered set must not have
    # grown past the one key per request id a stray extra delivery would otherwise add
    drained = _poll(
        lambda: _visible(ctx, queue_url),
        lambda n: n == 0,
        timeout_s=_PROPAGATION_DEADLINE_S, description=f"{queue_url} drained after recovery",
    )
    assert drained == 0, (
        f"the queue still reports {drained} messages after every refusal was supposed to be recovered"
    )
    final_keys = _keys(ctx, ctx.region, bucket)
    assert final_keys == expected, (
        f"after the queue drained the bucket holds {final_keys!r}, expected the same {expected!r} — "
        f"at-least-once redelivery is not a licence for the derivation to accumulate extra objects"
    )


_WRITER = """import json
import os

import boto3


def handler(event, context):
    bucket = os.environ["ANALYTICS_S3_BUCKET"]
    s3 = boto3.client("s3", region_name=os.environ["ANALYTICS_S3_REGION"])
    record = event["Records"][0]
    rc = int(record.get("attributes", {}).get("ApproximateReceiveCount", "0"))
    body = json.loads(record["body"])
    request_id = body["request_id"]
    evidence = json.dumps({"request_id": request_id, "rc": rc}, sort_keys=True)
    if rc <= 1:
        print("THREW " + evidence)
        raise RuntimeError("refusing first delivery of " + request_id)
    key = "analytics/" + request_id + ".json"
    s3.put_object(
        Bucket=bucket,
        Key=key,
        ContentType="application/json",
        Body=json.dumps(
            {"request_id": request_id, "status": "processed", "items_reconciled": 42}
        ).encode(),
    )
    print("OKAY " + evidence)
    return {"written": [key]}
"""


def _send(ctx, queue_url: str, request_ids: list) -> None:
    sqs = ctx.client("sqs")
    for request_id in request_ids:
        sqs.send_message(
            QueueUrl=queue_url,
            MessageBody=json.dumps(
                {"request_id": request_id, "customer_id": "CUST-12345",
                 "billing_period": "2024-01", "amount": 15234.56}
            ),
        )


def _visible(ctx, queue_url: str) -> int:
    attrs = ctx.client("sqs").get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]) + int(
        attrs["ApproximateNumberOfMessagesNotVisible"]
    )


def _evidence(ctx, fn_name: str, since_ms: int, prefix: str) -> list[dict]:
    """Every `PREFIX {json}` line the handler printed since *since_ms*. PAGINATED; keyed on
    (eventId, line) so a repeated poll never double-counts a real redelivery."""
    logs = ctx.client("logs")
    group = f"/aws/lambda/{fn_name}"
    found: dict[tuple[str, str], dict] = {}
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=since_ms
        ):
            for event in page.get("events", []):
                for raw in event.get("message", "").splitlines():
                    line = raw.strip()
                    if line.startswith(prefix):
                        found[(event["eventId"], line)] = json.loads(line[len(prefix):])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return list(found.values())


def _teardown(undo, *not_found: str):
    """A cleanup running *undo*, where a failed delete raises; only *not_found* codes mean it is
    already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=3.0, description="condition",
          allow_timeout=False):
    """Poll to *predicate*. With allow_timeout the last observation is RETURNED on timeout instead of
    raising, which is what an ABSENCE assertion needs: the caller asserts on the value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if allow_timeout:
        return last
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _lambda_role(ctx, statements: list) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-fnrole-")
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _cleanup() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="inline"),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")()

    ctx.on_cleanup(_cleanup)
    iam.put_role_policy(
        RoleName=role_name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _zipped(source: str) -> bytes:
    """The handler as a deployment package built in memory.

    Inlined rather than referenced as a `cdk synth` asset: the bootstrap bucket a synthesised
    Code.S3Bucket points at does not exist in this account, and the apply then fails with a
    NoSuchKey that reads exactly like a fidelity gap.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("index.py")
        info.external_attr = 0o644 << 16
        archive.writestr(info, source)
    return buffer.getvalue()


def _function(ctx, *, source: str, role_arn: str, **kwargs) -> str:
    """CreateFunction with the bounded retry a fresh IAM role needs, then polled out of Pending.

    A role that has just been created is not immediately assumable by Lambda and the create fails
    InvalidParameterValueException. IAM exposes no condition reporting that a role has become effective,
    so a bounded retry at FIRST USE is what makes this correct; CloudFormation hides the same wait
    inside its resource handler and a carve inherits none of it. Measured: two retries were needed.
    """
    lam = ctx.client("lambda")
    name = kwargs.pop("FunctionName", None) or ctx.unique_name("sim2real-scn-fn-")
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    deadline = time.monotonic() + 180.0
    last = None
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zipped(source)}, Tags={"sim2real": CHECK}, **kwargs,
            )
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateFunction still refused after 180s of role propagation: {last}"
                ) from exc
            time.sleep(5)
    config = _poll(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c["State"] != "Pending",
        timeout_s=300.0, description=f"function {name} left Pending",
    )
    assert config["State"] == "Active", (
        f"function {name} reached state {config['State']!r} ({config.get('StateReason')!r}), not Active"
    )
    return name


def _drop_function(ctx, name: str) -> None:
    """Delete the function, then reap its log group with the margin a buffered stream flush needs.

    delete_function does not remove /aws/lambda/<name>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group.
    """
    _teardown(lambda: ctx.client("lambda").delete_function(FunctionName=name),
              "ResourceNotFoundException")()
    _reap_log_group(ctx, f"/aws/lambda/{name}")


def _reap_log_group(ctx, log_group: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete *log_group* until *reads* consecutive reads find it absent.

    Raises if it is still coming back when *budget_s* runs out, rather than pretending it converged.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        if _log_group_present(ctx, log_group):
            absent = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                      "ResourceNotFoundException")()
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"{log_group} still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _log_group_present(ctx, log_group: str) -> bool:
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=log_group
    ):
        if any(g["logGroupName"] == log_group for g in page["logGroups"]):
            return True
    return False


def _bucket_in(ctx, region: str, prefix: str) -> str:
    """A bucket in *region*. CreateBucketConfiguration must be OMITTED for us-east-1 and present
    elsewhere: us-east-1 is the API's default location and rejects being named explicitly."""
    s3 = ctx.client("s3", region=region)
    bucket = ctx.unique_name(prefix)
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _drop_bucket(ctx, region, bucket))
    return bucket


def _drop_bucket(ctx, region: str, bucket: str) -> None:
    s3 = ctx.client("s3", region=region)
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objects = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                       for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys(ctx, region: str, bucket: str) -> list[str]:
    """PAGINATED keys. The account is shared and page one is not the answer."""
    keys: list[str] = []
    for page in ctx.client("s3", region=region).get_paginator("list_objects_v2").paginate(
        Bucket=bucket
    ):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
