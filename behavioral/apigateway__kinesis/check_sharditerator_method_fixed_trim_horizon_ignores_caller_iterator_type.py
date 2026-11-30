"""sharditerator-method-fixed-trim-horizon-ignores-caller-iterator-type."""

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

CHECK = "sharditerator-method-fixed-trim-horizon-ignores-caller-iterator-type"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "v1"

# The integration body pins the iterator type; the caller's own `type` query value never reaches it.
_PINNED = (
    '{"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "TRIM_HORIZON", '
    '"StreamName": "$input.params(\'stream-name\')"}'
)
# The twin forwards the caller's `type`, so the same request positions where the caller asked.
_FORWARDED = (
    '{"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "$input.params(\'type\')", '
    '"StreamName": "$input.params(\'stream-name\')"}'
)


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stream_gone(kinesis, name: str) -> bool:
    try:
        kinesis.describe_stream_summary(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_stream(ctx, kinesis, name: str) -> None:
    """Delete the stream and wait until Kinesis no longer knows it."""
    _teardown(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")()
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        if _stream_gone(kinesis, name):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name} still present after its delete")
        time.sleep(2)


def _shard_ids(kinesis, name: str):
    """The stream's shard ids, or None while ListShards does not see the new stream yet."""
    try:
        return [s["ShardId"] for s in kinesis.list_shards(StreamName=name)["Shards"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "ResourceInUseException"):
            return None
        raise


def _one_shard_stream(ctx, kinesis, name: str):
    """Create a one-shard stream, register its delete, wait until it serves; ``(arn, shard id)``."""
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_stream(ctx, kinesis, n))
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        shards = _shard_ids(kinesis, name) if summary["StreamStatus"] == "ACTIVE" else None
        if shards:
            assert len(shards) == 1, f"a ShardCount=1 stream listed shards {shards!r}"
            return summary["StreamARN"], shards[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {summary['StreamStatus']!r}, shards {shards!r}: not ready")
        time.sleep(2)


def _drop_role(iam, name: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="kinesis-access"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _gateway_role(ctx, iam, statements: list) -> str:
    """A role API Gateway assumes, holding only ``statements``; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-agw-kds-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    iam.put_role_policy(RoleName=name, PolicyName="kinesis-access",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return arn


def _drop_api(ctx, ag, api_id: str) -> None:
    """Delete the REST API, backing off while DeleteRestApi's own rate limit refuses it."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        left = ctx.time_left()
        time.sleep(min(6.0 * (attempt + 1), 20.0, max(1.0, (left or 60.0) - 5.0)))


def _kinesis_method(ag, ctx, api_id, resource_id, verb, action, role_arn, template, params):
    """An IAM-authorized method whose AWS integration calls Kinesis ``action`` with ``template``."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                  authorizationType="AWS_IAM", requestParameters=params)
    ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{action}",
        credentials=role_arn, passthroughBehavior="NEVER",
        requestParameters={"integration.request.header.Content-Type":
                           "'application/x-amz-json-1.1'"},
        requestTemplates={"application/json": template})
    for status, pattern in (("200", None), ("400", "4\\d{2}")):
        ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                               statusCode=status)
        extra = {} if pattern is None else {"selectionPattern": pattern}
        ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                                    statusCode=status, **extra)


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed(ctx, verb: str, url: str, *, headers=None, body: bytes = b""):
    """``(status, text)`` of one SigV4-signed execute-api request."""
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    creds = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method=verb, url=url, data=body, headers=hdrs)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body or None, method=verb, headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_ssl(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _until_ok(ctx, verb: str, url: str, what: str, **kw):
    """Repeat a signed call, at most 10 times with backoff, while the stage or the role is still
    propagating; return its JSON."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        status, text = _signed(ctx, verb, url, **kw)
        if status == 200:
            return json.loads(text)
        if time.monotonic() > deadline:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"{what}: last answer {status} {text[:300]!r}, never 200")


def _read_until(ctx, kinesis, iterator: str, last: bytes) -> list:
    """Every record's Data from ``iterator`` on, following the shard until ``last`` is read."""
    seen: list = []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while last not in seen:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(r["Data"] for r in page["Records"])
        iterator = page["NextShardIterator"]
        if last in seen:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{last!r} never read from the iterator; read {seen!r}")
        if not page["Records"]:
            time.sleep(1)
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A sharditerator method whose template fixes ShardIteratorType at TRIM_HORIZON hands back an
    iterator that reads the shard from its oldest record even when the caller asks for LATEST, while
    a twin that forwards the caller's type starts after the records already written.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-kds-iter-")
    stream_arn, shard_id = _one_shard_stream(ctx, kinesis, stream)

    early = [b"first-" + ctx.unique_name("r").encode(), b"second-" + ctx.unique_name("r").encode()]
    for data in early:
        kinesis.put_record(StreamName=stream, Data=data, PartitionKey="pk")

    role_arn = _gateway_role(ctx, iam, [
        {"Effect": "Allow", "Action": "kinesis:GetShardIterator", "Resource": stream_arn}])

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-kds-proxy-"),
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ctx, ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api_id, parentId=streams, pathPart="{stream-name}")["id"]
    params = {"method.request.path.stream-name": True,
              "method.request.querystring.shard-id": False,
              "method.request.querystring.type": False}
    for part, template in (("sharditerator", _PINNED), ("positioned", _FORWARDED)):
        res = ag.create_resource(restApiId=api_id, parentId=named, pathPart=part)["id"]
        _kinesis_method(ag, ctx, api_id, res, "GET", "GetShardIterator", role_arn, template, params)
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    query = urllib.parse.urlencode({"shard-id": shard_id, "type": "LATEST"})
    base = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}"
    pinned = _until_ok(ctx, "GET", f"{base}/sharditerator?{query}", "GET sharditerator")
    forwarded = _until_ok(ctx, "GET", f"{base}/positioned?{query}", "GET positioned")
    assert pinned.get("ShardIterator"), f"sharditerator answered no ShardIterator: {pinned!r}"
    assert forwarded.get("ShardIterator"), f"positioned answered no ShardIterator: {forwarded!r}"

    late = b"third-" + ctx.unique_name("r").encode()
    kinesis.put_record(StreamName=stream, Data=late, PartitionKey="pk")

    from_pinned = _read_until(ctx, kinesis, pinned["ShardIterator"], late)
    assert from_pinned == early + [late], (
        f"the TRIM_HORIZON iterator should read {early + [late]!r} from the shard's start, "
        f"read {from_pinned!r}"
    )
    from_forwarded = _read_until(ctx, kinesis, forwarded["ShardIterator"], late)
    assert from_forwarded == [late], (
        f"the forwarded LATEST iterator should read only the record put after it, read "
        f"{from_forwarded!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
