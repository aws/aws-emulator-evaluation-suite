"""gateway-target-openapi-schema-from-s3-object-rejected-until-uploaded."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import EnvProvider, SharedCredentialProvider
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-openapi-schema-from-s3-object-rejected-until-uploaded"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore-control", "s3"]

_REFUSAL_CODE = "ValidationException"
_TARGET = "catalog"
_SCHEMA = {
    "openapi": "3.0.3",
    "info": {"title": "catalog", "version": "1.0.0"},
    "servers": [{"url": "https://example.com/catalog"}],
    "paths": {
        "/items": {"get": {"operationId": "listItems",
                           "responses": {"200": {"description": "the items"}}}},
        "/items/{itemId}": {"get": {
            "operationId": "getItem",
            "parameters": [{"name": "itemId", "in": "path", "required": True,
                            "schema": {"type": "string"}}],
            "responses": {"200": {"description": "one item"}},
        }},
    },
}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A gateway target whose OpenAPI schema names an S3 object not yet uploaded is refused; once
    uploaded, the identical target is READY and the gateway advertises the object's operations.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-schema-openapi.html
    """
    control = ctx.client("bedrock-agentcore-control")
    s3 = ctx.client("s3")
    bucket = _bucket_name(ctx)
    key = "schemas/catalog.json"
    role_arn = _gateway_role(ctx, bucket)
    _create_bucket(ctx, s3, bucket)
    gateway = _ready_gateway(ctx, control, role_arn)
    gateway_id = gateway["gatewayId"]
    assert not (bad := ctx.published_url_mismatch(gateway["gatewayUrl"])), bad

    uri = f"s3://{bucket}/{key}"
    request = {
        "gatewayIdentifier": gateway_id,
        "name": _TARGET,
        "targetConfiguration": {"mcp": {"openApiSchema": {
            "s3": {"uri": uri, "bucketOwnerAccountId": ctx.account}}}},
        "credentialProviderConfigurations": [{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {"service": "execute-api"}},
        }],
    }
    try:
        made = control.create_gateway_target(**request)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        tid = made["targetId"]
        ctx.on_cleanup(lambda: _delete_target(control, gateway_id, tid))
        raise AssertionError(f"CreateGatewayTarget accepted the absent schema object {uri!r}")
    # The message names the request's URI; its bucket is compared as a placeholder.
    message = message.replace(bucket, "<bucket>")
    want = (_REFUSAL_CODE, f"The provided S3 URI s3://<bucket>/{key} does not exist")
    assert (code, message) == want, (
        f"expected {want!r} for the absent schema object, got {(code, message)!r}"
    )
    assert _target_names(control, gateway_id) == [], (
        f"targets {_target_names(control, gateway_id)!r} exist although the create was refused"
    )

    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(_SCHEMA).encode(),
                  ContentType="application/json")
    tid = control.create_gateway_target(**request)["targetId"]
    ctx.on_cleanup(lambda: _delete_target(control, gateway_id, tid))
    target = _settle(lambda: control.get_gateway_target(gatewayIdentifier=gateway_id,
                                                        targetId=tid), "gateway target")
    assert target["status"] == "READY", (
        f"the identical target settled at {target['status']!r}: {target.get('statusReasons')!r}"
    )
    reported = target["targetConfiguration"]["mcp"]["openApiSchema"]["s3"]["uri"]
    assert reported == uri, f"GetGatewayTarget reports schema {reported!r}, expected {uri!r}"

    tools = _tool_names(ctx, gateway["gatewayUrl"])
    expected = sorted(f"{_TARGET}___{op}" for op in ("getItem", "listItems"))
    assert tools == expected, f"tools/list advertised {tools!r}, expected {expected!r}"


def _credentials(ctx):
    """The run's own keys, read from the tool environment the context provides."""
    env = ctx.subprocess_env()
    found = EnvProvider(environ=env).load()
    if found is None and env.get("AWS_SHARED_CREDENTIALS_FILE"):
        found = SharedCredentialProvider(creds_filename=env["AWS_SHARED_CREDENTIALS_FILE"],
                                         profile_name=env.get("AWS_PROFILE", "default")).load()
    assert found is not None, "the tool environment carries no signing keys"
    return found.get_frozen_credentials()


def _tool_names(ctx, url):
    """Tool names from one SigV4-signed MCP tools/list call to the gateway."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": "2025-03-26"}
    signed = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(_credentials(ctx), "bedrock-agentcore", ctx.region).add_auth(signed)
    dial, extra = ctx.endpoint_route(url)
    resp = requests.post(dial, data=body, headers={**dict(signed.headers.items()), **extra},
                         verify=ctx.http_verify, timeout=60)
    assert resp.status_code == 200, f"tools/list got HTTP {resp.status_code}: {resp.text[:300]!r}"
    text = resp.text.strip()
    if not text.startswith("{"):
        data = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert data, f"tools/list answered neither JSON nor SSE: {text[:300]!r}"
        text = data[-1]
    return sorted(t["name"] for t in json.loads(text)["result"]["tools"])


def _settle(read, what):
    deadline = time.monotonic() + 240
    while True:
        got = read()
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} after 240s")
        time.sleep(2)


def _target_names(control, gateway_id):
    names, token = [], None
    while True:
        kwargs = {"gatewayIdentifier": gateway_id}
        if token:
            kwargs["nextToken"] = token
        page = control.list_gateway_targets(**kwargs)
        names.extend(t["name"] for t in page["items"])
        token = page.get("nextToken")
        if not token:
            return names


def _ready_gateway(ctx, control, role_arn):
    name = "".join(c for c in ctx.unique_name("sim2real-xsvc-gws3") if c.isalnum() or c == "-")
    for attempt in range(10):
        try:
            gateway = control.create_gateway(name=name[:48].rstrip("-"), roleArn=role_arn,
                                             protocolType="MCP", authorizerType="AWS_IAM",
                                             tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role can take a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    gid = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_gateway(control, gid))
    settled = _settle(lambda: control.get_gateway(gatewayIdentifier=gid), "gateway")
    assert settled["status"] == "READY", (
        f"gateway settled at {settled['status']!r}: {settled.get('statusReasons')!r}"
    )
    return gateway


def _await_gone(read, what):
    deadline = time.monotonic() + 180
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable 180s after its delete")
        time.sleep(2)


def _delete_target(control, gid, tid):
    try:
        control.delete_gateway_target(gatewayIdentifier=gid, targetId=tid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _await_gone(lambda: control.get_gateway_target(gatewayIdentifier=gid, targetId=tid),
                "gateway target")


def _delete_gateway(control, gid):
    try:
        control.delete_gateway(gatewayIdentifier=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _await_gone(lambda: control.get_gateway(gatewayIdentifier=gid), "gateway")


def _bucket_name(ctx):
    raw = ctx.unique_name("sim2real-xsvc-gws3-").lower()
    return "".join(c if c.isalnum() or c == "-" else "-" for c in raw)[:63].strip("-")


def _create_bucket(ctx, s3, bucket):
    # us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _drop_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _gateway_role(ctx, bucket):
    """A gateway service role that may read the schema bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-gws3-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="schema-read",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="schema-read"),
        "NoSuchEntity"))
    return role["Arn"]


def _gone_ok(undo, code):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
