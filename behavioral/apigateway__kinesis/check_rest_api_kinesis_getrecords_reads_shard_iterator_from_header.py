"""rest-api-kinesis-getrecords-reads-shard-iterator-from-header."""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-kinesis-getrecords-reads-shard-iterator-from-header"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "reader"
# The method maps the caller's Shard-Iterator header into the GetRecords body field.
_GET_RECORDS_TEMPLATE = '{"ShardIterator": "$input.params(\'Shard-Iterator\')"}'


def _gone_ok(undo, *codes):
    """A teardown calling ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _delete_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(30, 4 * 2**attempt))


def _drop_role(iam, role, policy):
    for undo, code in (
        (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity"),
        (lambda: iam.delete_role(RoleName=role), "NoSuchEntity"),
    ):
        _gone_ok(undo, code)()


def _left(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url, headers):
    """One SigV4-signed GET against execute-api; (status, body text), status None on a socket error."""
    frozen = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="GET", url=url, headers=headers)
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    outgoing = urllib.request.Request(url, method="GET", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(outgoing, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _as_object(text):
    try:
        parsed = json.loads(text)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _read_through_api(ctx, url, iterator, wanted_seqs):
    """GET the stage with ``iterator`` in the header until every wanted sequence number is returned.

    The credentials role needs a few seconds to become usable after IAM accepts it.
    """
    deadline = time.monotonic() + _left(ctx, 120.0)
    while True:
        status, text = _signed_get(ctx, url, {"Shard-Iterator": iterator})
        body = _as_object(text)
        seqs = [r.get("SequenceNumber") for r in body.get("Records", [])]
        if status == 200 and set(wanted_seqs) <= set(seqs):
            return body
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"GET {url} never returned records {wanted_seqs!r}; last {status!r}: {text[:400]!r}"
            )
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST method proxying Kinesis GetRecords takes its ShardIterator from the caller's
    Shard-Iterator header: each iterator sent reads the shard from exactly its own position.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-shardread-")
    kinesis.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-shardread-role-")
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
    ctx.on_cleanup(lambda: _drop_role(iam, role, "read-records"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-records",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "kinesis:GetRecords", "Resource": stream_arn}
                ],
            }
        ),
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-shardread-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="records")["id"]
    # Only a SigV4-signed caller of this account reaches the stream through the stage.
    apigw.put_method(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.header.Shard-Iterator": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetRecords",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": _GET_RECORDS_TEMPLATE},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200", selectionPattern=""
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    first = ctx.unique_name("sim2real-first-")
    second = ctx.unique_name("sim2real-second-")
    seq_first = kinesis.put_record(StreamName=stream, Data=first.encode(), PartitionKey="pk-one")[
        "SequenceNumber"
    ]
    seq_second = kinesis.put_record(
        StreamName=stream,
        Data=second.encode(),
        PartitionKey="pk-two",
        SequenceNumberForOrdering=seq_first,
    )["SequenceNumber"]
    shard_id = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]

    def _iterator_at(seq):
        return kinesis.get_shard_iterator(
            StreamName=stream,
            ShardId=shard_id,
            ShardIteratorType="AT_SEQUENCE_NUMBER",
            StartingSequenceNumber=seq,
        )["ShardIterator"]

    url = f"{ctx.api_url(api_id, _STAGE)}/records"

    from_first = _read_through_api(ctx, url, _iterator_at(seq_first), [seq_first, seq_second])
    records = from_first["Records"]
    seqs = [r["SequenceNumber"] for r in records]
    assert seqs[:2] == [seq_first, seq_second], (
        f"an iterator at the first record must read both records in shard order, got {seqs!r}"
    )
    datas = [base64.b64decode(r["Data"]).decode() for r in records[:2]]
    assert datas == [first, second], f"the records carried {datas!r}, expected {[first, second]!r}"
    keys = [r["PartitionKey"] for r in records[:2]]
    assert keys == ["pk-one", "pk-two"], f"the records carried partition keys {keys!r}"
    assert isinstance(from_first.get("NextShardIterator"), str) and from_first["NextShardIterator"], (
        f"GetRecords through the stage returned no NextShardIterator: {sorted(from_first)!r}"
    )

    from_second = _read_through_api(ctx, url, _iterator_at(seq_second), [seq_second])
    later = [r["SequenceNumber"] for r in from_second["Records"]]
    assert later == [seq_second], (
        f"an iterator at the second record must start there and never return the first, got {later!r}"
    )
    assert base64.b64decode(from_second["Records"][0]["Data"]).decode() == second, (
        f"the second read carried {from_second['Records'][0]['Data']!r}, expected {second!r} encoded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
