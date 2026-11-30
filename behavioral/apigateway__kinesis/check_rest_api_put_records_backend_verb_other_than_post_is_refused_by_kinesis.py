"""rest-api-put-records-backend-verb-other-than-post-is-refused-by-kinesis."""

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

CHECK = "rest-api-put-records-backend-verb-other-than-post-is-refused-by-kinesis"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "v1"
_KINESIS_JSON = "application/x-amz-json-1.1"
_RECORDS_TEMPLATE = (
    '{"StreamName": "$input.params(\'stream-name\')", "Records": ['
    "#foreach($r in $input.path('$.records'))"
    '{"Data": "$util.base64Encode($r.data)", "PartitionKey": "$r.key"}'
    "#if($foreach.hasNext),#end#end]}"
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _put_signed(ctx, signer_client, url, payload):
    """One SigV4-signed execute-api PUT: (status, text), status None when nothing answered."""
    creds = signer_client._request_signer._credentials.get_frozen_credentials()
    data = json.dumps(payload).encode()
    signed = AWSRequest(method="PUT", url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method="PUT", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _put_until(ctx, signer_client, url, payload, accept, what):
    """Signed PUTs until ``accept(status, text)``; at most 10 tries, backing off for IAM to settle."""
    pause = 2.0
    last = (None, "")
    for _ in range(10):
        last = _put_signed(ctx, signer_client, url, payload)
        if accept(*last):
            return last
        left = ctx.time_left()
        if left is not None and left < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"{what}: last answer was {last[0]!r} {last[1][:400]!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Kinesis takes its actions only as HTTP POST: a PutRecords integration whose backend verb is
    PUT writes nothing, while its POST twin on the same stream and role writes the records.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")
    prefix = ctx.unique_name("sim2real-xsvc-kverb-")
    stream = f"{prefix}-s"

    kinesis.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]

    role = f"{prefix}-role"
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
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecords", "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="put-own", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-own"), "NoSuchEntity")
    )

    api_id = ag.create_rest_api(
        name=f"{prefix}-api", endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    named = ag.create_resource(restApiId=api_id, parentId=root, pathPart="{stream-name}")["id"]
    for part, backend_verb in (("via-post", "POST"), ("via-put", "PUT")):
        res = ag.create_resource(restApiId=api_id, parentId=named, pathPart=part)["id"]
        ag.put_method(
            restApiId=api_id,
            resourceId=res,
            httpMethod="PUT",
            authorizationType="AWS_IAM",
            requestParameters={"method.request.path.stream-name": True},
        )
        ag.put_integration(
            restApiId=api_id,
            resourceId=res,
            httpMethod="PUT",
            type="AWS",
            integrationHttpMethod=backend_verb,
            uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecords",
            credentials=role_arn,
            requestParameters={"integration.request.header.Content-Type": f"'{_KINESIS_JSON}'"},
            requestTemplates={"application/json": _RECORDS_TEMPLATE},
            passthroughBehavior="NEVER",
        )
        for status, pattern in (("200", None), ("400", r"4\d{2}")):
            ag.put_method_response(
                restApiId=api_id, resourceId=res, httpMethod="PUT", statusCode=status
            )
            extra = {} if pattern is None else {"selectionPattern": pattern}
            ag.put_integration_response(
                restApiId=api_id, resourceId=res, httpMethod="PUT", statusCode=status, **extra
            )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/{stream}"

    # Positive control first: the POST twin writes once the role is assumable.
    first = {"records": [{"data": f"{prefix}-first", "key": "pk-first"}]}
    status, text = _put_until(
        ctx,
        ag,
        f"{base}/via-post",
        first,
        lambda s, t: s == 200 and _failed_count(t) == 0,
        "the POST-verb PutRecords integration never wrote a record",
    )
    first_seq = json.loads(text)["Records"][0]["SequenceNumber"]

    # The one broken thing: the backend verb is PUT, so Kinesis's 404 maps to method 400.
    refused = {"records": [{"data": f"{prefix}-refused", "key": "pk-refused"}]}
    status, text = _put_signed(ctx, ag, f"{base}/via-put", refused)
    assert (status, text.strip()) == (400, "<UnknownOperationException/>"), (
        f"a PUT backend request must be refused by Kinesis as UnknownOperationException, "
        f"got {status!r} {text[:300]!r}"
    )

    # The identical request through the POST twin still writes.
    second = {"records": [{"data": f"{prefix}-second", "key": "pk-second"}]}
    status, text = _put_signed(ctx, ag, f"{base}/via-post", second)
    assert status == 200 and _failed_count(text) == 0, (
        f"the POST twin must keep writing after the refusal, got {status!r} {text[:300]!r}"
    )
    second_seq = json.loads(text)["Records"][0]["SequenceNumber"]

    stored = _drain_shard(ctx, kinesis, stream, {first_seq, second_seq})
    datas = sorted(r["Data"].decode() for r in stored)
    assert datas == sorted([f"{prefix}-first", f"{prefix}-second"]), (
        f"the shard must hold exactly the two POST-written records and nothing from the PUT, "
        f"got {datas!r}"
    )


def _failed_count(text):
    try:
        return json.loads(text).get("FailedRecordCount")
    except ValueError:
        return None


def _drain_shard(ctx, kinesis, stream, wanted):
    """Every record on the stream's one shard, read until ``wanted`` are seen and it is caught up."""
    shard = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen = []
    deadline = time.monotonic() + min(90.0, max(10.0, (ctx.time_left() or 90.0) - 60.0))
    while True:
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        seen.extend(page["Records"])
        it = page["NextShardIterator"]
        have = {r["SequenceNumber"] for r in seen}
        if wanted <= have and page.get("MillisBehindLatest", 0) == 0 and not page["Records"]:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"read {len(seen)} record(s); the written ones never all appeared")
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
