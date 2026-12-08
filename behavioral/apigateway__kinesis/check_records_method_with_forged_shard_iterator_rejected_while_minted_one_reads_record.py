"""records-method-with-forged-shard-iterator-rejected-while-minted-one-reads-record."""
from __future__ import annotations

import base64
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

CHECK = "records-method-with-forged-shard-iterator-rejected-while-minted-one-reads-record"
GROUP = "kinesis-proxy"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "probe"
_TAG = {"sim2real": "apigateway-kinesis-records"}
_FORGED = "sim2real-this-is-not-a-shard-iterator"
_APIGW_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """The iterator a sharditerator method mints feeds a records method mapping the Shard-Iterator
    header into GetRecords, which returns the put record; a forged header is refused by Kinesis.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-recstream-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _wait_stream_active(ctx, kinesis, stream)
    shard_id = _only_shard(ctx, kinesis, stream)

    role = ctx.unique_name("sim2real-xsvc-recrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_APIGW_TRUST),
        Tags=[{"Key": "sim2real", "Value": "apigateway-kinesis-records"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-stream",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["kinesis:GetShardIterator", "kinesis:GetRecords"],
                        "Resource": stream_arn,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-stream"),
            "NoSuchEntity",
        )
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-recapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    iterator_template = (
        '{"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "TRIM_HORIZON", '
        f'"StreamName": "{stream}"}}'
    )
    records_template = '{"ShardIterator": "$input.params(\'Shard-Iterator\')"}'
    _kinesis_get_method(
        apigw, api_id, root, "sharditerator", "GetShardIterator", role_arn, ctx.region,
        {"method.request.querystring.shard-id": False}, iterator_template,
    )
    _kinesis_get_method(
        apigw, api_id, root, "records", "GetRecords", role_arn, ctx.region,
        {"method.request.header.Shard-Iterator": False}, records_template,
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    marker = ctx.unique_name("sim2real-xsvc-recdata-")
    put = kinesis.put_record(StreamName=stream, Data=marker.encode(), PartitionKey="pk-1")

    iterator_url = f"{base}/sharditerator?{urllib.parse.urlencode({'shard-id': shard_id})}"
    _, text = _get_until(
        ctx,
        iterator_url,
        {},
        lambda s, t: s == 200 and "ShardIterator" in _as_object(t),
        "GET sharditerator minting an iterator",
    )
    minted = _as_object(text)["ShardIterator"]
    assert isinstance(minted, str) and minted, f"empty ShardIterator in {text[:300]!r}"

    # Positive control: the minted iterator, carried in the header, reads the put record.
    _, text = _get_until(
        ctx,
        f"{base}/records",
        {"Shard-Iterator": minted},
        lambda s, t: s == 200 and _as_object(t).get("Records"),
        "GET records with the minted iterator returning the put record",
    )
    page = _as_object(text)
    seen = [(r["SequenceNumber"], base64.b64decode(r["Data"]).decode()) for r in page["Records"]]
    assert seen == [(put["SequenceNumber"], marker)], (
        f"GET records read {seen!r}, expected only the one put record"
    )
    assert isinstance(page.get("NextShardIterator"), str) and page["NextShardIterator"], (
        f"GET records carried no NextShardIterator: {text[:300]!r}"
    )

    # The refusal: a header that no GetShardIterator call minted.
    status, text = _signed_get(ctx, f"{base}/records", {"Shard-Iterator": _FORGED})
    body = _as_object(text)
    got = (status, body.get("__type"), body.get("message", body.get("Message")))
    assert got == (400, "InvalidArgumentException", "Invalid ShardIterator."), (
        f"GET records with a forged iterator answered {got!r}; full body {text[:400]!r}"
    )
    assert "Records" not in body, f"a refused read still returned records: {text[:300]!r}"


def _kinesis_get_method(apigw, api_id, parent, part, action, role_arn, region, params, template):
    """A GET method on /``part`` whose AWS integration POSTs ``action`` to Kinesis."""
    res = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters=params,
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:kinesis:action/{action}",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestTemplates={"application/json": template},
    )
    for status in ("200", "400"):
        apigw.put_method_response(
            restApiId=api_id, resourceId=res, httpMethod="GET", statusCode=status
        )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200", selectionPattern=""
    )
    apigw.put_integration_response(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        statusCode="400",
        selectionPattern=r"4\d{2}",
    )


def _teardown(undo, *gone: str):
    """A cleanup running ``undo``; only the resource's own not-found codes count as deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _wait_stream_active(ctx, kinesis, stream: str) -> str:
    """The stream's ARN once DescribeStreamSummary reports it ACTIVE."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        assert time.monotonic() < deadline, f"stream stuck in {summary['StreamStatus']!r}"
        time.sleep(2)


def _only_shard(ctx, kinesis, stream: str) -> str:
    """The id of the single shard a ShardCount=1 stream describes once it lists one."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        shards = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"]
        if shards:
            break
        assert time.monotonic() < deadline, "the ACTIVE stream described no shard"
        time.sleep(2)
    assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
    return shards[0]["ShardId"]


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str, headers: dict):
    """(status, text) of one GET signed with SigV4 for execute-api; status None on no answer."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="GET", url=url, headers=dict(headers))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method="GET", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _get_until(ctx, url: str, headers: dict, accept, what: str):
    """Signed requests until ``accept(status, text)`` holds, at most 10 with backoff."""
    for attempt in range(10):
        status, text = _signed_get(ctx, url, headers)
        if accept(status, text):
            return status, text
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"{what}: last answer {status} {text[:300]!r}")


def _as_object(text: str) -> dict:
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
