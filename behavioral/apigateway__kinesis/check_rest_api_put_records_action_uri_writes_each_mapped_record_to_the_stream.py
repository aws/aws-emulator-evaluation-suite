"""rest-api-put-records-action-uri-writes-each-mapped-record-to-the-stream."""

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

CHECK = "rest-api-put-records-action-uri-writes-each-mapped-record-to-the-stream"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "live"
_WIRE_TYPE = "application/x-amz-json-1.1"
# Client batch {"items": [{"body": ..., "shard_key": ...}]} -> Kinesis PutRecords input.
_BATCH_TEMPLATE = (
    "#set($items = $input.path('$.items'))"
    '{"StreamName": "$input.params(\'stream-name\')", "Records": ['
    "#foreach($it in $items)"
    '{"Data": "$util.base64Encode($it.body)", "PartitionKey": "$it.shard_key"}'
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


def _ssl_for(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_put(ctx, client, url, doc):
    """SigV4 (execute-api) PUT of ``doc`` as JSON: (status, text), status None when nothing answered."""
    creds = client._request_signer._credentials.get_frozen_credentials()
    raw = json.dumps(doc).encode()
    aws_req = AWSRequest(method="PUT", url=url, data=raw, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(aws_req)
    req = urllib.request.Request(url, data=raw, method="PUT", headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_for(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _first_write(ctx, client, url, doc):
    """PUT ``doc`` until the integration answers 200 with a JSON body; at most 10 tries for IAM."""
    wait = 2.0
    answer = (None, "")
    for _ in range(10):
        answer = _signed_put(ctx, client, url, doc)
        if answer[0] == 200 and answer[1].startswith("{") and "Records" in answer[1]:
            return json.loads(answer[1])
        remaining = ctx.time_left()
        if remaining is not None and remaining < wait + 30:
            break
        time.sleep(wait)
        wait = min(wait * 1.6, 15.0)
    raise AssertionError(f"the PutRecords method never wrote: last {answer[0]!r} {answer[1][:300]!r}")


def _records_at(ctx, kinesis, stream, sequence_numbers):
    """The stream's records keyed by sequence number, read from its one shard until all are seen."""
    shard_id = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"][0]["ShardId"]
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    found = {}
    stop_at = time.monotonic() + min(90.0, max(10.0, (ctx.time_left() or 90.0) - 60.0))
    while not set(sequence_numbers) <= set(found):
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        for rec in out["Records"]:
            found[rec["SequenceNumber"]] = rec
        iterator = out["NextShardIterator"]
        if time.monotonic() > stop_at:
            missing = sorted(set(sequence_numbers) - set(found))
            raise AssertionError(f"{len(missing)} written record(s) never appeared on the shard")
        if not out["Records"]:
            time.sleep(1)
    return found


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A PUT method integrated with the Kinesis ``action/PutRecords`` URI turns one client batch into
    one record per item on the path's stream, each carrying its mapped data and partition key.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")
    base_name = ctx.unique_name("sim2real-xsvc-kbatch-")
    stream = f"{base_name}-stream"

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
    arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    role_name = f"{base_name}-exec"
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    exec_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecords", "Resource": arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="batch-write", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="batch-write"),
            "NoSuchEntity",
        )
    )

    api = ag.create_rest_api(
        name=f"{base_name}-api", endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api, parentId=root_id, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api, parentId=streams, pathPart="{stream-name}")["id"]
    batch = ag.create_resource(restApiId=api, parentId=named, pathPart="records")["id"]
    ag.put_method(
        restApiId=api,
        resourceId=batch,
        httpMethod="PUT",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    ag.put_integration(
        restApiId=api,
        resourceId=batch,
        httpMethod="PUT",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecords",
        credentials=exec_arn,
        requestParameters={"integration.request.header.Content-Type": f"'{_WIRE_TYPE}'"},
        requestTemplates={"application/json": _BATCH_TEMPLATE},
        passthroughBehavior="NEVER",
    )
    ag.put_method_response(restApiId=api, resourceId=batch, httpMethod="PUT", statusCode="200")
    ag.put_integration_response(restApiId=api, resourceId=batch, httpMethod="PUT", statusCode="200")
    ag.create_deployment(restApiId=api, stageName=_STAGE)

    items = [
        {"body": f"{base_name}-payload-{i}", "shard_key": f"key-{i}-{base_name[-6:]}"}
        for i in range(3)
    ]
    result = _first_write(
        ctx, ag, f"{ctx.api_url(api, _STAGE)}/streams/{stream}/records", {"items": items}
    )
    assert result.get("FailedRecordCount") == 0, f"expected no failed records, got {result!r}"
    entries = result.get("Records", [])
    assert len(entries) == len(items), (
        f"PutRecords answers one entry per request record: expected {len(items)}, got {entries!r}"
    )
    sequence_numbers = [e.get("SequenceNumber") or "" for e in entries]
    assert all(isinstance(n, str) and n.isdigit() for n in sequence_numbers), (
        f"each sequence number is a non-empty digit string, got lengths "
        f"{[len(str(n)) for n in sequence_numbers]}"
    )
    assert len(set(sequence_numbers)) == len(items), (
        f"each record gets its own sequence number, got {len(set(sequence_numbers))} distinct"
    )

    stored = _records_at(ctx, kinesis, stream, sequence_numbers)
    for item, seq in zip(items, sequence_numbers):
        rec = stored[seq]
        got = (rec["Data"].decode("utf-8"), rec["PartitionKey"])
        assert got == (item["body"], item["shard_key"]), (
            f"the record at the entry's sequence number must carry the item it answers: "
            f"expected {(item['body'], item['shard_key'])!r}, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
