"""sharditerator-template-pins-trim-horizon-whatever-type-the-caller-sends."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sharditerator-template-pins-trim-horizon-whatever-type-the-caller-sends"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "reader"
_CONTENT_TYPE = {"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"}
# A template with a literal iterator type: a caller's ?type= never reaches Kinesis.
_PINNED = (
    '{"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "TRIM_HORIZON",'
    ' "StreamName": "$input.params(\'stream-name\')"}'
)
# The control: the same method forwarding the caller's ?type= as the iterator type.
_FORWARDED = (
    '{"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "$input.params(\'type\')",'
    ' "StreamName": "$input.params(\'stream-name\')"}'
)


def _undo(fn, *gone_codes):
    """A teardown calling ``fn``; only the resource's own not-found codes count as done."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _within(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _await(ctx, read, done, *, want_s, what):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` otherwise."""
    end = time.monotonic() + _within(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _stream_shards(kin, name):
    """Shard ids of ``name``, or None while ListShards does not see the new stream yet."""
    try:
        return [s["ShardId"] for s in kin.list_shards(StreamName=name)["Shards"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "ResourceInUseException"):
            return None
        raise


def _reader_role(ctx, iam, stream_arn):
    """A role API Gateway assumes, allowed only GetShardIterator on the check's stream."""
    name = ctx.unique_name()
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "check", "Value": "kinesis-proxy"}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="iterator"), "NoSuchEntity")()
        _undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "kinesis:GetShardIterator", "Resource": stream_arn}
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="iterator", PolicyDocument=json.dumps(policy))
    return arn


def _iterator_method(ctx, ag, api, resource, template, role_arn):
    """GET on ``resource`` calling Kinesis GetShardIterator with ``template`` as its body."""
    ag.put_method(
        restApiId=api, resourceId=resource, httpMethod="GET", authorizationType="AWS_IAM",
        requestParameters={
            "method.request.querystring.shard-id": False,
            "method.request.querystring.type": False,
        },
    )
    ag.put_integration(
        restApiId=api,
        resourceId=resource,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetShardIterator",
        credentials=role_arn,
        requestParameters=_CONTENT_TYPE,
        requestTemplates={"application/json": template},
        passthroughBehavior="NEVER",
    )
    for status in ("200", "400"):
        ag.put_method_response(
            restApiId=api, resourceId=resource, httpMethod="GET", statusCode=status
        )
    ag.put_integration_response(
        restApiId=api, resourceId=resource, httpMethod="GET", statusCode="200"
    )
    ag.put_integration_response(
        restApiId=api, resourceId=resource, httpMethod="GET", statusCode="400",
        selectionPattern=r"4\d{2}",
    )


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url):
    """(status, body) of one SigV4-signed GET to the stage."""
    keys = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(keys, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method="GET", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _role_settled(ag, api, resource, path):
    """Test-invoke ``resource`` until three answers in a row show API Gateway assuming and using
    the new credentials role, which IAM propagates eventually."""
    clean, pause = 0, 2.0
    for _ in range(20):
        answer = ag.test_invoke_method(
            restApiId=api, resourceId=resource, httpMethod="GET", pathWithQueryString=path
        )
        text = answer.get("body", "") + answer.get("log", "")
        if "AccessDenied" in text or "assume the provided role" in text:
            clean = 0
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
            continue
        clean += 1
        if clean == 3:
            return
        time.sleep(2)
    raise AssertionError(f"the credentials role never settled: {answer.get('body', '')[:300]!r}")


def _iterator_from(ctx, url):
    """The ShardIterator the stage returns for ``url``, waiting out IAM propagation (10 tries)."""
    pause = 2.0
    for _ in range(10):
        status, body = _signed_get(ctx, url)
        if not (status == 400 and "AccessDeniedException" in body):
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    assert status == 200, f"GET {urllib.parse.urlsplit(url).path} answered {status} {body[:300]!r}"
    iterator = json.loads(body).get("ShardIterator")
    assert iterator, f"the stage answered no ShardIterator: {body[:300]!r}"
    return iterator


def _drain(ctx, kin, iterator, want):
    """Data strings read from ``iterator`` until ``want`` has been seen and the shard is caught up."""
    seen = []
    end = time.monotonic() + _within(ctx, 60.0)
    while True:
        page = kin.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(r["Data"].decode() for r in page["Records"])
        iterator = page["NextShardIterator"]
        if want in seen and page["MillisBehindLatest"] == 0:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{want!r} never arrived on the iterator; read {seen!r}")
        if not page["Records"]:
            time.sleep(1)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A sharditerator method whose template fixes ShardIteratorType to TRIM_HORIZON hands back an
    iterator at the shard's start even when the caller asks ?type=LATEST, while a twin forwarding
    the caller's type starts after the existing record.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kin = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name()
    role_arn = _reader_role(ctx, iam, f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{stream}")
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"check": "kinesis-proxy"})
    ctx.on_cleanup(
        _undo(lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")
    )
    _await(
        ctx,
        lambda: kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE",
        want_s=180.0,
        what=f"stream {stream} becoming ACTIVE",
    )
    shard = _await(ctx, lambda: _stream_shards(kin, stream), bool, want_s=60.0,
                   what="ListShards seeing the new stream")[0]
    earlier = ctx.unique_name("earlier-")
    kin.put_record(StreamName=stream, Data=earlier.encode(), PartitionKey="one")

    api = ag.create_rest_api(
        name=ctx.unique_name(), tags={"check": "kinesis-proxy"}
    )["id"]
    ctx.on_cleanup(_undo(lambda: ag.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api, parentId=streams, pathPart="{stream-name}")["id"]
    pinned = ag.create_resource(restApiId=api, parentId=named, pathPart="sharditerator")["id"]
    forwarded = ag.create_resource(restApiId=api, parentId=named, pathPart="typed-iterator")["id"]
    _iterator_method(ctx, ag, api, pinned, _PINNED, role_arn)
    _iterator_method(ctx, ag, api, forwarded, _FORWARDED, role_arn)
    _role_settled(ag, api, pinned, f"/streams/{stream}/sharditerator?shard-id={shard}")
    ag.create_deployment(restApiId=api, stageName=_STAGE)
    base = ctx.api_url(api, _STAGE)
    query = urllib.parse.urlencode({"shard-id": shard, "type": "LATEST"})

    from_pinned = _iterator_from(ctx, f"{base}/streams/{stream}/sharditerator?{query}")
    from_forwarded = _iterator_from(ctx, f"{base}/streams/{stream}/typed-iterator?{query}")
    later = ctx.unique_name("later-")
    kin.put_record(StreamName=stream, Data=later.encode(), PartitionKey="one")

    pinned_reads = _drain(ctx, kin, from_pinned, later)
    assert pinned_reads == [earlier, later], (
        f"the TRIM_HORIZON iterator read {pinned_reads!r}; expected both records, oldest first"
    )
    forwarded_reads = _drain(ctx, kin, from_forwarded, later)
    assert forwarded_reads == [later], (
        f"the LATEST iterator read {forwarded_reads!r}; expected only the record put after it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
