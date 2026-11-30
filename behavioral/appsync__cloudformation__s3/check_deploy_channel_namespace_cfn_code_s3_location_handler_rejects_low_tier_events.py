"""deploy-channel-namespace-cfn-code-s3-location-handler-rejects-low-tier-events."""
from __future__ import annotations

import json
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-channel-namespace-cfn-code-s3-location-handler-rejects-low-tier-events"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation", "s3"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

_REFUSAL = "tier below floor"


def _handler(floor: int) -> str:
    """An onPublish handler that marks every event whose payload tier is under ``floor``."""
    return (
        "export function onPublish(ctx) {\n"
        f"  const floor = {floor};\n"
        "  return ctx.events.map((e) =>\n"
        f"    e.payload.tier < floor ? {{ ...e, error: '{_REFUSAL}' }} : e);\n"
        "}\n"
    )


def _stack_status(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """Poll until the stack reaches a terminal status; return it."""
    cutoff = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > cutoff:
            raise AssertionError(f"stack held {status!r} past {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _stack_status(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete reached {final!r}")


def _delete_bucket(s3, bucket: str, keys: list[str]) -> None:
    """Remove the handler objects and then the bucket; a missing bucket counts as gone."""
    try:
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _template(api_name: str, code_uri: str) -> str:
    api_id = {"Fn::GetAtt": ["Events", "ApiId"]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Events": {
                "Type": "AWS::AppSync::Api",
                "Properties": {
                    "Name": api_name,
                    "EventConfig": {
                        "AuthProviders": [{"AuthType": "API_KEY"}],
                        "ConnectionAuthModes": [{"AuthType": "API_KEY"}],
                        "DefaultPublishAuthModes": [{"AuthType": "API_KEY"}],
                        "DefaultSubscribeAuthModes": [{"AuthType": "API_KEY"}],
                    },
                    "Tags": [{"Key": "sim2real", "Value": "code-s3"}],
                },
            },
            "Key": {"Type": "AWS::AppSync::ApiKey", "Properties": {"ApiId": api_id}},
            "Gate": {
                "Type": "AWS::AppSync::ChannelNamespace",
                "Properties": {"ApiId": api_id, "Name": "gate", "CodeS3Location": code_uri},
            },
        },
        "Outputs": {
            "ApiId": {"Value": api_id},
            "Http": {"Value": {"Fn::GetAtt": ["Events", "Dns.Http"]}},
            "ApiKey": {"Value": {"Fn::GetAtt": ["Key", "ApiKey"]}},
            "GateArn": {"Value": {"Ref": "Gate"}},
        },
    })


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}


def _context(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _publish(url: str, key: str, payloads: list, verify) -> dict:
    data = json.dumps({"channel": "gate/entry", "events": [json.dumps(p) for p in payloads]})
    req = urllib.request.Request(
        url, data=data.encode(), method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    with urllib.request.urlopen(req, timeout=30, context=_context(verify)) as resp:
        assert resp.status == 200, f"publish answered HTTP {resp.status}"
        return json.loads(resp.read())


def _split(answer: dict) -> tuple[list, list]:
    """``(accepted indexes, [(index, refusal fields)])`` of a publish answer."""
    accepted = sorted(s["index"] for s in answer["successful"])
    refused = sorted(
        (f["index"], {k: v for k, v in f.items() if k not in ("index", "identifier")})
        for f in answer["failed"]
    )
    return accepted, refused


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A ChannelNamespace's CodeS3Location loads its handler from S3 on create and on update: the
    loaded handler refuses events under its floor, drift reads never return the write-only
    location, and an update to new code lets the refused event through on the same namespace.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-channelnamespace.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/publish-http.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-evcode-").lower()
    keys = ["handlers/strict.js", "handlers/lenient.js"]
    strict, lenient = _handler(5), _handler(1)

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(s3, b, keys))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "code-s3"}]})
    s3.put_object(Bucket=bucket, Key=keys[0], Body=strict.encode())
    s3.put_object(Bucket=bucket, Key=keys[1], Body=lenient.encode())

    api_name = ctx.unique_name("sim2real-xsvc-evcode-api-")
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-evcode-"),
        TemplateBody=_template(api_name, f"s3://{bucket}/{keys[0]}"),
        Tags=[{"Key": "sim2real", "Value": "code-s3"}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _stack_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create reached {status!r}, expected CREATE_COMPLETE"
    out = _outputs(cfn, stack_id)

    ns = appsync.get_channel_namespace(apiId=out["ApiId"], name="gate")["channelNamespace"]
    assert ns.get("codeHandlers") == strict, (
        f"namespace code is {ns.get('codeHandlers')!r}, expected the S3 object's {strict!r}"
    )
    publish_url = ctx.endpoint_url(out["Http"]) + "/event"
    answer = _publish(publish_url, out["ApiKey"], [{"tier": 7}, {"tier": 3}], ctx.http_verify)
    assert _split(answer) == ([0], [(1, {"code": "CustomError", "message": _REFUSAL})]), (
        f"under the floor-5 handler the publish answered {answer!r}"
    )

    drift = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Gate")
    actual = json.loads(drift["StackResourceDrift"]["ActualProperties"])
    assert actual.get("Name") == "gate", f"drift read of the namespace returned {actual!r}"
    assert "CodeS3Location" not in actual, (
        f"the namespace's read returned write-only CodeS3Location: {sorted(actual)!r}"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(api_name, f"s3://{bucket}/{keys[1]}"))
    status = _stack_status(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"stack update reached {status!r}, expected UPDATE_COMPLETE"
    assert _outputs(cfn, stack_id)["GateArn"] == out["GateArn"], (
        "changing CodeS3Location replaced the channel namespace"
    )
    ns = appsync.get_channel_namespace(apiId=out["ApiId"], name="gate")["channelNamespace"]
    assert ns.get("codeHandlers") == lenient, (
        f"after the update the namespace code is {ns.get('codeHandlers')!r}, expected {lenient!r}"
    )
    answer = _publish(publish_url, out["ApiKey"], [{"tier": 7}, {"tier": 3}], ctx.http_verify)
    assert _split(answer) == ([0, 1], []), f"under the floor-1 handler the publish answered {answer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
