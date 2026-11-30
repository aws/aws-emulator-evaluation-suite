"""rest-api-kinesis-proxy-reads-records-back-decoded-in-shard-order."""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-kinesis-proxy-reads-records-back-decoded-in-shard-order"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

STAGE = "proxy"
_JSON_1_1 = "'application/x-amz-json-1.1'"

# GetRecords answer reshaped by the integration response: every record's Data decoded to text.
_RECORDS_RESPONSE = (
    "#set($batch = $input.path('$.Records'))"
    '{"values":[#foreach($r in $batch)"$util.base64Decode($r.Data)"'
    '#if($foreach.hasNext),#end#end],'
    '"next":"$input.path(\'$.NextShardIterator\')"}'
)


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Text bodies posted through a Kinesis PutRecord integration land base64-encoded on the shard,
    and GetShardIterator plus GetRecords integrations hand them back decoded, in sequence order.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-xsvc-kread-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_unless_missing(
        lambda: ctx.client("kinesis").delete_stream(StreamName=stream,
                                                    EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    stream_arn = _active_stream_arn(ctx, kinesis, stream)

    role_arn = _proxy_role(ctx, stream_arn,
                           ["kinesis:PutRecord", "kinesis:GetShardIterator", "kinesis:GetRecords"])

    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-kread-api-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_unless_missing(
        lambda: ctx.client("apigateway").delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    def action(path, verb, kinesis_action, template_type, template, response_template=None):
        rid = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart=path)["id"]
        ag.put_method(restApiId=api_id, resourceId=rid, httpMethod=verb,
                      authorizationType="AWS_IAM")
        ag.put_integration(
            restApiId=api_id, resourceId=rid, httpMethod=verb, type="AWS",
            integrationHttpMethod="POST",
            uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{kinesis_action}",
            credentials=role_arn,
            requestParameters={"integration.request.header.Content-Type": _JSON_1_1},
            requestTemplates={template_type: template}, passthroughBehavior="NEVER",
        )
        for code, pattern in (("200", ""), ("400", r"4\d{2}")):
            ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod=verb,
                                   statusCode=code)
            extra = {}
            if code == "200" and response_template:
                extra["responseTemplates"] = {"application/json": response_template}
            ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod=verb,
                                        statusCode=code, selectionPattern=pattern, **extra)

    action("record", "POST", "PutRecord", "text/plain",
           '{"StreamName":"%s","Data":"$util.base64Encode($input.body)",'
           '"PartitionKey":"$input.params(\'pk\')"}' % stream)
    action("iterator", "GET", "GetShardIterator", "application/json",
           '{"StreamName":"%s","ShardId":"$input.params(\'shard\')",'
           '"ShardIteratorType":"AT_SEQUENCE_NUMBER",'
           '"StartingSequenceNumber":"$input.params(\'seq\')"}' % stream)
    action("records", "GET", "GetRecords", "application/json",
           '{"ShardIterator":"$util.escapeJavaScript($input.params(\'Shard-Iterator\'))",'
           '"Limit":10}', _RECORDS_RESPONSE)
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    base = ctx.api_url(api_id, STAGE)

    values = [ctx.unique_name(f"line{i}-") for i in range(3)]
    puts = []
    for i, value in enumerate(values):
        query = urllib.parse.urlencode({"pk": "pk-lines"})
        status, text = _call_until_ok(ctx, "POST", f"{base}/record?{query}", value.encode(),
                                      "text/plain", "SequenceNumber")
        assert status == 200, f"POST /record #{i}: expected 200, got {status}: {text[:300]!r}"
        put = json.loads(text)
        assert re.fullmatch(r"shardId-\d{12}", put["ShardId"]), (
            f"POST /record #{i}: ShardId must be shardId- and 12 digits, got {put['ShardId']!r}")
        assert re.fullmatch(r"\d+", put["SequenceNumber"]), (
            f"POST /record #{i}: SequenceNumber must be decimal digits, "
            f"got {put['SequenceNumber']!r}")
        puts.append(put)
    shard = puts[0]["ShardId"]
    assert all(p["ShardId"] == shard for p in puts), f"one-shard stream, got {puts!r}"
    seqs = [int(p["SequenceNumber"]) for p in puts]
    assert seqs[0] < seqs[1] < seqs[2], f"sequence numbers must strictly increase, got {seqs!r}"

    query = urllib.parse.urlencode({"shard": shard, "seq": puts[0]["SequenceNumber"]})
    status, text = _call_until_ok(ctx, "GET", f"{base}/iterator?{query}", None, None,
                                  "ShardIterator")
    assert status == 200, f"GET /iterator: expected 200, got {status}: {text[:300]!r}"
    iterator = json.loads(text)["ShardIterator"]

    read = []
    deadline = time.monotonic() + _bounded(ctx, 60.0)
    while len(read) < len(values):
        status, text = _call_until_ok(ctx, "GET", f"{base}/records", None, None, '"values"',
                                      {"Shard-Iterator": iterator})
        assert status == 200, f"GET /records: expected 200, got {status}: {text[:300]!r}"
        page = json.loads(text)
        read.extend(page["values"])
        iterator = page["next"]
        if len(read) < len(values):
            assert time.monotonic() < deadline, f"only {read!r} read back of {values!r}"
            time.sleep(1)
    assert read == values, f"API read-back must be {values!r} in put order, got {read!r}"

    # Independent read at the stream: the bytes Kinesis holds are the posted text bodies.
    sdk_iter = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=puts[0]["SequenceNumber"])["ShardIterator"]
    held = []
    deadline = time.monotonic() + _bounded(ctx, 60.0)
    while len(held) < len(values):
        batch = kinesis.get_records(ShardIterator=sdk_iter, Limit=10)
        held.extend((r["Data"], r["PartitionKey"], r["SequenceNumber"]) for r in batch["Records"])
        sdk_iter = batch["NextShardIterator"]
        if len(held) < len(values):
            assert time.monotonic() < deadline, f"stream held only {held!r}"
            time.sleep(1)
    expected = [(v.encode(), "pk-lines", puts[i]["SequenceNumber"]) for i, v in enumerate(values)]
    assert held == expected, f"stream must hold {expected!r}, got {held!r}"


def _active_stream_arn(ctx, kinesis, stream):
    """The stream's ARN once it reports ACTIVE (bounded)."""
    deadline = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        assert time.monotonic() < deadline, f"stream stuck in {summary['StreamStatus']!r}"
        time.sleep(2)


def _proxy_role(ctx, stream_arn, actions):
    """A role API Gateway assumes, allowed ``actions`` on this one stream."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-kread-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="stream", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": stream_arn}]}))
    ctx.on_cleanup(_unless_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream"), "NoSuchEntity"))
    return arn


def _bounded(ctx, want):
    """``want`` seconds, or less when the runner leaves this check less time."""
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 20.0))


def _call_until_ok(ctx, verb, url, body, ctype, marker, extra_headers=None):
    """Signed calls until a 200 holding ``marker``: each integration's first use of the fresh role
    can fail while it propagates, so back off and retry, 10 attempts at most."""
    pause = 2.0
    for _ in range(10):
        status, text = _call(ctx, verb, url, body, ctype, extra_headers)
        if status == 200 and marker in text:
            break
        if ctx.time_left() is not None and ctx.time_left() < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    return status, text


def _call(ctx, verb, url, body, ctype, extra_headers=None):
    """(status, text) of one execute-api SigV4-signed request."""
    headers = dict(extra_headers or {})
    if ctype:
        headers["Content-Type"] = ctype
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method=verb, url=url, data=body, headers=headers)
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    out = urllib.request.Request(url, data=body, method=verb, headers=dict(req.headers))
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _unless_missing(undo, *codes):
    """A teardown running ``undo``; it tolerates only the named not-found codes."""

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
