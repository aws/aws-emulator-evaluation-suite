"""http-api-kinesis-putrecord-role-without-put-permission-rejected-until-granted."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-kinesis-putrecord-role-without-put-permission-rejected-until-granted"
GROUP = "integrations"
SERVICES = ["apigatewayv2", "kinesis"]

_TAG = {"sim2real": "apigw-kinesis-put-denied"}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _gone(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _drop_stream(kinesis, name, attempts=20):
    """Delete the stream and wait until DescribeStream no longer finds it."""
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _only_shard(ctx, kinesis, stream_arn):
    """The stream's one shard id, polling while ListShards does not yet see the new stream."""
    deadline = time.monotonic() + min(60.0, ctx.time_left() - 30)
    while True:
        try:
            shards = kinesis.list_shards(StreamARN=stream_arn)["Shards"]
            assert len(shards) == 1, f"a one-shard stream must list one shard, got {shards!r}"
            return shards[0]["ShardId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ResourceInUseException"):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(1)


def _policy(actions, stream_arn):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": stream_arn}],
        }
    )


def _post(ctx, url, payload):
    """One SigV4-signed POST of ``payload`` as JSON; returns (status, text)."""
    body = json.dumps(payload).encode()
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=body, headers=dict(req.headers), verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _post_until(ctx, url, payload, want, what):
    """Re-post while a role's permissions propagate; at most 10 tries with backoff."""
    last = None
    delay = 1.0
    for _ in range(10):
        last = _post(ctx, url, payload)
        if last[0] == want:
            return last
        if ctx.time_left() < delay + 30:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what}: expected HTTP {want}, last answer {last!r}")


def _all_records(kinesis, stream, shard_id):
    """Every record on the shard from its trim horizon to the tip, as (data, partition key)."""
    it = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    out = []
    for _ in range(30):
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        out.extend((r["Data"].decode(), r["PartitionKey"]) for r in page["Records"])
        it = page.get("NextShardIterator")
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            return out
        if not it:
            return out
        time.sleep(1)
    raise AssertionError(f"the shard read never reached the tip; read so far {out!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A Kinesis-PutRecord route whose credentials role lacks kinesis:PutRecord gets Kinesis's own
    AccessDeniedException passed back and writes no record, while a permitted twin route writes;
    granting that action makes the same route land its record on the shard it reports."""
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")
    marker = ctx.unique_name("sim2real-xsvc-rec-")

    stream = ctx.unique_name("sim2real-xsvc-putstream-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAG
    )
    ctx.on_cleanup(_gone(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]
    shard_id = _only_shard(ctx, kinesis, stream_arn)

    # The refused role is created first and holds a real stream permission, just not PutRecord.
    roles = {}
    for label, actions in (("kin-short", ["kinesis:DescribeStreamSummary"]), ("kin-full", ["kinesis:PutRecord"])):
        role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
        roles[label] = (
            role,
            iam.create_role(
                RoleName=role,
                AssumeRolePolicyDocument=json.dumps(_TRUST),
                Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
            )["Role"]["Arn"],
        )
        ctx.on_cleanup(_gone(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
        iam.put_role_policy(RoleName=role, PolicyName="stream-access", PolicyDocument=_policy(actions, stream_arn))
    short_role, short_arn = roles["kin-short"]

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-kinapi-"), ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_gone(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    for path, role_arn in (("/put", roles["kin-full"][1]), ("/short", short_arn)):
        integ = agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationSubtype="Kinesis-PutRecord",
            PayloadFormatVersion="1.0",
            CredentialsArn=role_arn,
            RequestParameters={
                "StreamName": stream,
                "Data": "$request.body.reading",
                "PartitionKey": "$request.body.device",
            },
        )["IntegrationId"]
        agw.create_route(
            ApiId=api_id,
            RouteKey=f"POST {path}",
            Target=f"integrations/{integ}",
            AuthorizationType="AWS_IAM",
        )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    device = f"{marker}-dev"
    before = {"reading": f"{marker}-before", "device": device}
    _, text = _post_until(ctx, f"{base}/put", before, 200, "the permitted PutRecord route")
    assert json.loads(text).get("ShardId") == shard_id, f"PutRecord must report the one shard, got {text!r}"

    refused = {"reading": f"{marker}-refused", "device": device}
    status, text = _post(ctx, f"{base}/short", refused)
    assert status == 400, f"a role without kinesis:PutRecord must be refused with 400, got {status}: {text!r}"
    err = json.loads(text)
    code = (err.get("__type") or "").rsplit("#", 1)[-1]
    message = err.get("message") or err.get("Message") or ""
    # The assumed-role session name is minted per request; everything around it is known.
    prefix = f"User: arn:aws:sts::{ctx.account}:assumed-role/{short_role}/"
    session = message[len(prefix):].split(" ", 1)[0] if message.startswith(prefix) else ""
    expected = (
        f"{prefix}{session} is not authorized to perform: kinesis:PutRecord on resource: "
        f"{stream_arn} because no identity-based policy allows the kinesis:PutRecord action"
    )
    assert (code, message) == ("AccessDeniedException", expected) and session, (
        f"expected Kinesis's AccessDeniedException for the route's own role, got {(code, message)!r}"
    )

    after = {"reading": f"{marker}-after", "device": device}
    status, text = _post(ctx, f"{base}/put", after)
    assert status == 200, f"the permitted route must keep writing, got {status}: {text!r}"
    records = _all_records(kinesis, stream, shard_id)
    assert records == [(before["reading"], device), (after["reading"], device)], (
        f"the shard must hold only the two permitted records in order, got {records!r}"
    )

    iam.put_role_policy(
        RoleName=short_role,
        PolicyName="stream-access",
        PolicyDocument=_policy(["kinesis:DescribeStreamSummary", "kinesis:PutRecord"], stream_arn),
    )
    granted = {"reading": f"{marker}-granted", "device": device}
    _, text = _post_until(ctx, f"{base}/short", granted, 200, "the route after the grant")
    put = json.loads(text)
    assert put.get("ShardId") == shard_id, f"the granted PutRecord must report the one shard, got {text!r}"
    records = _all_records(kinesis, stream, shard_id)
    assert records[-1] == (granted["reading"], device) and refused["reading"] not in [r[0] for r in records], (
        f"the granted record must land last and the refused one never, got {records!r}"
    )

    agw.delete_api(ApiId=api_id)
    _drop_stream(kinesis, stream, attempts=max(1, int(min(240.0, ctx.time_left() - 30) / 2)))
    try:
        kinesis.describe_stream_summary(StreamName=stream)
        raise AssertionError(f"stream {stream!r} still described after its delete completed")
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == "ResourceNotFoundException", (
            f"a deleted stream must read as ResourceNotFoundException, got {exc.response['Error']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
