"""deploy-channel-namespace-cfn-api-id-change-replaces-old-api-publish-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-channel-namespace-cfn-api-id-change-replaces-old-api-publish-rejected"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

# REVIEW_IN_PROGRESS is deliberately absent: a stack there has not run yet.
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

_SPACE = "ledger"


def _settle(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack's status once it stops changing."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(4)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete settled at {status!r}")


def _drop_key(appsync, api_id: str, key_id: str) -> None:
    try:
        appsync.delete_api_key(apiId=api_id, id=key_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _template(prefix: str, owner: str) -> str:
    key_auth = [{"AuthType": "API_KEY"}]
    resources: dict = {}
    outputs: dict = {}
    for logical in ("Origin", "Target"):
        resources[logical] = {
            "Type": "AWS::AppSync::Api",
            "Properties": {
                "Name": f"{prefix}-{logical.lower()}",
                "EventConfig": {
                    "AuthProviders": key_auth,
                    "ConnectionAuthModes": key_auth,
                    "DefaultPublishAuthModes": key_auth,
                    "DefaultSubscribeAuthModes": key_auth,
                },
                "Tags": [{"Key": "sim2real", "Value": prefix}],
            },
        }
        outputs[f"{logical}Id"] = {"Value": {"Fn::GetAtt": [logical, "ApiId"]}}
        outputs[f"{logical}Http"] = {"Value": {"Fn::GetAtt": [logical, "Dns.Http"]}}
    resources["Space"] = {
        "Type": "AWS::AppSync::ChannelNamespace",
        "Properties": {"ApiId": {"Fn::GetAtt": [owner, "ApiId"]}, "Name": _SPACE},
    }
    outputs["SpaceArn"] = {"Value": {"Fn::GetAtt": ["Space", "ChannelNamespaceArn"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09", "Resources": resources, "Outputs": outputs,
    })


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}


def _post_events(url: str, headers: dict, channel: str, payloads: list, verify) -> tuple:
    """POST ``payloads`` to an Event API ``/event`` path: ``(status, parsed body)``."""
    body = json.dumps({"channel": channel, "events": [json.dumps(p) for p in payloads]}).encode()
    request = urllib.request.Request(
        f"{url}/event", data=body, method="POST",
        headers={**headers, "content-type": "application/json"},
    )
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(request, timeout=30.0, context=tls) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """ApiId of an AWS::AppSync::ChannelNamespace is create-only: retargeting it replaces the
    namespace, so the old API refuses publishes to it while the new API accepts them.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack = ctx.unique_name("sim2real-xsvc-nsmove-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(stack, "Origin"),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack settled at {status!r}, expected CREATE_COMPLETE"
    before = _outputs(cfn, stack_id)
    origin, target = before["OriginId"], before["TargetId"]

    keys = {}
    for api_id in (origin, target):
        key_id = appsync.create_api_key(apiId=api_id, description="sim2real-xsvc-nsmove")["apiKey"]["id"]
        ctx.on_cleanup(lambda a=api_id, k=key_id: _drop_key(appsync, a, k))
        keys[api_id] = key_id

    def publish(api_id: str, host: str) -> tuple:
        url, route = ctx.endpoint_route(host)
        return _post_events(url, {**route, "x-api-key": keys[api_id]}, f"{_SPACE}/entries",
                            [{"entry": 1}], ctx.http_verify)

    code, body = publish(origin, before["OriginHttp"])
    assert code == 200 and body["failed"] == [], f"publishing before the move answered {code}: {body!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(stack, "Target"))
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the ApiId update settled at {status!r}, expected UPDATE_COMPLETE"
    after = _outputs(cfn, stack_id)
    assert (after["OriginId"], after["TargetId"]) == (origin, target), "an API changed identity"
    assert after["SpaceArn"] != before["SpaceArn"], "the namespace ARN survived a create-only change"
    assert after["SpaceArn"].endswith(f"apis/{target}/channelNamespace/{_SPACE}"), (
        "the new namespace ARN is not under the target API"
    )
    moved = appsync.get_channel_namespace(apiId=target, name=_SPACE)["channelNamespace"]
    assert moved["channelNamespaceArn"] == after["SpaceArn"], "GetChannelNamespace disagrees with GetAtt"
    try:
        stale = appsync.get_channel_namespace(apiId=origin, name=_SPACE)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("NotFoundException", "Channel namespace not found."), (
            f"reading the replaced namespace answered {err['Code']!r}: {err['Message']!r}"
        )
    else:
        raise AssertionError(f"the origin API still holds the namespace: {stale['channelNamespace']!r}")

    code, body = publish(origin, before["OriginHttp"])
    assert (code, body) == (401, {"errors": [{"errorType": "UnauthorizedException"}]}), (
        f"publishing to the replaced namespace answered {code}: {body!r}"
    )

    code, body = publish(target, after["TargetHttp"])
    assert code == 200, f"publishing to the moved namespace answered {code}: {body!r}"
    assert body["failed"] == [] and [e["index"] for e in body["successful"]] == [0], (
        f"the moved namespace's publish result was {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
