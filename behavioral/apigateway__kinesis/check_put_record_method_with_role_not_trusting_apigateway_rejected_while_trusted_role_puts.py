"""put-record-method-with-role-not-trusting-apigateway-rejected-while-trusted-role-puts."""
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

CHECK = "put-record-method-with-role-not-trusting-apigateway-rejected-while-trusted-role-puts"
GROUP = "kinesis-proxy"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "probe"
_TAG = {"sim2real": "apigateway-kinesis-trust"}
_PUT_TEMPLATE = (
    '{"StreamName": "%s", "Data": "$util.base64Encode($input.path(\'$.data\'))", '
    '"PartitionKey": "$input.path(\'$.pk\')"}'
)
# Surfaces which gateway response API Gateway chose, beside its own message.
_FIVE_XX_TEMPLATE = (
    '{"responseType": "$context.error.responseType", "message": $context.error.messageString}'
)


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A PutRecord method whose credentials role does not trust apigateway.amazonaws.com answers the
    generic DEFAULT_5XX gateway response and writes nothing; a trusting role with that policy puts.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/supported-gateway-response-types.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-truststream-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _wait_stream_active(ctx, kinesis, stream)
    shard_id = _only_shard(ctx, kinesis, stream)

    put_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
        }
    )
    roles = {}
    for label, principal in (("trusted", "apigateway.amazonaws.com"), ("untrusted", "lambda.amazonaws.com")):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        roles[label] = iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=_trust(principal),
            Tags=[{"Key": "sim2real", "Value": "apigateway-kinesis-trust"}],
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName="put-record", PolicyDocument=put_policy)
        ctx.on_cleanup(
            _teardown(
                lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="put-record"),
                "NoSuchEntity",
            )
        )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-trustapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    for label, role_arn in roles.items():
        _put_record_method(apigw, api_id, root, label, role_arn, ctx.region, stream)
    apigw.put_gateway_response(
        restApiId=api_id,
        responseType="DEFAULT_5XX",
        responseTemplates={"application/json": _FIVE_XX_TEMPLATE},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    # Positive control first, retried across role propagation.
    good = ctx.unique_name("sim2real-xsvc-trustok-")
    status, text = _post_until(
        ctx,
        f"{base}/trusted",
        {"data": good, "pk": "pk-1"},
        lambda s, t: s == 200 and "SequenceNumber" in _as_object(t),
        "POST /trusted putting the record",
    )
    put = _as_object(text)
    assert put.get("ShardId") == shard_id, f"POST /trusted answered {text[:300]!r}"

    # The refusal: API Gateway cannot assume a role whose trust policy names another service.
    bad = ctx.unique_name("sim2real-xsvc-trustno-")
    status, text = _signed_post(ctx, f"{base}/untrusted", {"data": bad, "pk": "pk-1"})
    body = _as_object(text)
    got = (status, body.get("responseType"), body.get("message"))
    assert got == (500, "DEFAULT_5XX", "Internal server error"), (
        f"POST /untrusted answered {got!r}; full body {text[:400]!r}"
    )

    # The trusted twin still puts after the refusal, with a marker of its own.
    again = ctx.unique_name("sim2real-xsvc-trustagain-")
    status, text = _signed_post(ctx, f"{base}/trusted", {"data": again, "pk": "pk-2"})
    assert status == 200 and "SequenceNumber" in _as_object(text), (
        f"POST /trusted after the refusal answered {status}: {text[:300]!r}"
    )

    # A record put straight into Kinesis closes the window: the shard is read through it, so
    # anything the refused call wrote is ahead of it and seen.
    sentinel = ctx.unique_name("sim2real-xsvc-trustend-")
    end = kinesis.put_record(StreamName=stream, Data=sentinel.encode(), PartitionKey="pk-3")
    datas = _distinct(_all_records(ctx, kinesis, stream, shard_id, end["SequenceNumber"]))
    assert datas == [good, again, sentinel], (
        f"the shard holds {datas!r}, expected the two trusted records then the direct one"
    )


def _put_record_method(apigw, api_id, parent, part, role_arn, region, stream):
    """A POST method on /``part`` whose AWS integration POSTs PutRecord as ``role_arn``."""
    res = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM"
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=res,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:kinesis:action/PutRecord",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestTemplates={"application/json": _PUT_TEMPLATE % stream},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200", selectionPattern=""
    )


def _all_records(ctx, kinesis, stream, shard_id, through_seq):
    """Decoded data of every record from the shard's start through ``through_seq``."""
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    out, seqs = [], []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        out += [r["Data"].decode() for r in page["Records"]]
        seqs += [r["SequenceNumber"] for r in page["Records"]]
        if through_seq in seqs:
            return out
        iterator = page["NextShardIterator"]
        assert time.monotonic() < deadline, f"record {through_seq!r} never read back; saw {out!r}"
        if not page["Records"]:
            time.sleep(1)


def _distinct(datas):
    """``datas`` in shard order with repeats dropped, so a retried put counts once."""
    return list(dict.fromkeys(datas))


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


def _signed_post(ctx, url: str, payload: dict):
    """(status, text) of one JSON POST signed with SigV4 for execute-api; None on no answer."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    data = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    signed = AWSRequest(method="POST", url=url, data=data, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _post_until(ctx, url: str, payload: dict, accept, what: str):
    """Signed requests until ``accept(status, text)`` holds, at most 10 with backoff."""
    for attempt in range(10):
        status, text = _signed_post(ctx, url, payload)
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
