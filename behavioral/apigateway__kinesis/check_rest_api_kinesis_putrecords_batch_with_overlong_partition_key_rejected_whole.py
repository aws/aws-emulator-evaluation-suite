"""rest-api-kinesis-putrecords-batch-with-overlong-partition-key-rejected-whole."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-kinesis-putrecords-batch-with-overlong-partition-key-rejected-whole"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

STAGE = "batch"
_KEY_LIMIT = 256

# The caller posts {"entries":[{"text":..,"key":..}]}; the template builds the PutRecords input.
_BATCH_TEMPLATE = (
    '{"StreamName":"%s","Records":['
    "#foreach($e in $input.path('$.entries'))"
    '{"Data":"$util.base64Encode($e.text)","PartitionKey":"$e.key"}'
    "#if($foreach.hasNext),#end#end]}"
)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A PutRecords integration batch holding one 257-character partition key is refused whole
    with Kinesis's ValidationException through the mapped 400, so its valid sibling never lands,
    while the same batch with a 256-character key writes both entries.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecordsRequestEntry.html
    """
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-xsvc-kbatch-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_absent_ok(
        lambda: ctx.client("kinesis").delete_stream(StreamName=stream,
                                                    EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + _within(ctx, 120.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stuck in {summary['StreamStatus']!r}"
        time.sleep(2)

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-kbatch-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="batch", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecords",
            "Resource": summary["StreamARN"]}]}))
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch"),
                              "NoSuchEntity"))

    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-kbatch-api-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_absent_ok(
        lambda: ctx.client("apigateway").delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="batch")["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="PUT", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="PUT", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecords",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"},
        requestTemplates={"application/json": _BATCH_TEMPLATE % stream},
        passthroughBehavior="NEVER",
    )
    for code, pattern in (("200", ""), ("400", "400")):
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="PUT",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="PUT",
                                    statusCode=code, selectionPattern=pattern)
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    url = f"{ctx.api_url(api_id, STAGE)}/batch"

    # Positive control: a batch whose key sits exactly at the limit is written.
    control = [{"text": ctx.unique_name("ctl-"), "key": "k" * _KEY_LIMIT}]
    status, text = _send_until_accepted(ctx, url, control)
    assert status == 200, f"control batch: expected 200, got {status}: {text[:300]!r}"
    accepted = json.loads(text)
    assert accepted["FailedRecordCount"] == 0, f"control batch reported {text[:300]!r}"

    # The one broken thing: the second entry's key is one character over the limit.
    sibling = ctx.unique_name("sib-")
    long_key = "q" * (_KEY_LIMIT + 1)
    refused = [{"text": sibling, "key": "s"}, {"text": ctx.unique_name("bad-"), "key": long_key}]
    status, text = _signed_put(ctx, url, refused)
    assert status == 400, f"over-long key batch: expected 400, got {status}: {text[:300]!r}"
    error = json.loads(text)
    expected = (
        f"1 validation error detected: Value '{long_key}' at 'records.2.member.partitionKey' "
        f"failed to satisfy constraint: Member must have length less than or equal to "
        f"{_KEY_LIMIT}"
    )
    got = (error.get("__type"), error.get("message"))
    assert got == ("ValidationException", expected), (
        f"expected ValidationException with {expected!r}, got {got!r}"
    )

    # Restore: the same batch with the key cut back to the limit writes both entries.
    restored = [refused[0], {"text": refused[1]["text"], "key": "q" * _KEY_LIMIT}]
    status, text = _signed_put(ctx, url, restored)
    assert status == 200, f"restored batch: expected 200, got {status}: {text[:300]!r}"
    assert json.loads(text)["FailedRecordCount"] == 0, f"restored batch reported {text[:300]!r}"

    # Independent read of the whole shard: the refused batch added nothing.
    want = [e["text"] for e in control + restored]
    held = _read_shard(ctx, kinesis, stream, len(want))
    assert held == want, (
        f"the shard must hold exactly {want!r} (no entry of the refused batch), got {held!r}"
    )


def _read_shard(ctx, kinesis, stream, at_least):
    """Every record's Data on the one shard, decoded, read to the tip once ``at_least`` arrived."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(StreamName=stream, ShardId=shard,
                                    ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    texts = []
    deadline = time.monotonic() + _within(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        texts.extend(r["Data"].decode() for r in page["Records"])
        it = page["NextShardIterator"]
        if not page["Records"] and page.get("MillisBehindLatest") == 0 and len(texts) >= at_least:
            return texts
        assert time.monotonic() < deadline, f"shard read did not reach the tip: {texts!r}"
        time.sleep(1)


def _within(ctx, want):
    """``want`` seconds, capped by the time the runner leaves this check."""
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 20.0))


def _send_until_accepted(ctx, url, entries):
    """Signed PUTs while the fresh role propagates to API Gateway; 10 attempts at most."""
    pause = 2.0
    for _ in range(10):
        status, text = _signed_put(ctx, url, entries)
        if status == 200 and "FailedRecordCount" in text:
            break
        if ctx.time_left() is not None and ctx.time_left() < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    return status, text


def _signed_put(ctx, url, entries):
    """(status, text) of one SigV4-signed JSON PUT of ``{"entries": entries}``."""
    body = json.dumps({"entries": entries}).encode()
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="PUT", url=url, data=body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    sent = urllib.request.Request(url, data=body, method="PUT", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(sent, timeout=30, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _absent_ok(undo, *codes):
    """A teardown for ``undo`` that treats only the named codes as already deleted."""

    def teardown():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return teardown


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
