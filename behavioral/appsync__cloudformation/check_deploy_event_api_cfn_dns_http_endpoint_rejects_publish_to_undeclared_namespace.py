"""deploy-event-api-cfn-dns-http-endpoint-rejects-publish-to-undeclared-namespace."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-api-cfn-dns-http-endpoint-rejects-publish-to-undeclared-namespace"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """Read the stack until its status is terminal and return it; raise once the budget is spent."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, 300.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _body(api_name: str, namespaces: list[str]) -> str:
    resources = {
        "EventApi": {
            "Type": "AWS::AppSync::Api",
            "Properties": {
                "Name": api_name,
                "EventConfig": {
                    "AuthProviders": [{"AuthType": "API_KEY"}],
                    "ConnectionAuthModes": [{"AuthType": "API_KEY"}],
                    "DefaultPublishAuthModes": [{"AuthType": "API_KEY"}],
                    "DefaultSubscribeAuthModes": [{"AuthType": "API_KEY"}],
                },
                "Tags": [{"Key": "sim2real", "Value": "dns-http"}],
            },
        },
        "PublisherKey": {
            "Type": "AWS::AppSync::ApiKey",
            "Properties": {"ApiId": {"Fn::GetAtt": ["EventApi", "ApiId"]}},
        },
    }
    for i, ns in enumerate(namespaces):
        resources[f"Space{i}"] = {
            "Type": "AWS::AppSync::ChannelNamespace",
            "Properties": {"ApiId": {"Fn::GetAtt": ["EventApi", "ApiId"]}, "Name": ns},
        }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "Id": {"Value": {"Fn::GetAtt": ["EventApi", "ApiId"]}},
            "HttpHost": {"Value": {"Fn::GetAtt": ["EventApi", "Dns.Http"]}},
            "Key": {"Value": {"Fn::GetAtt": ["PublisherKey", "ApiKey"]}},
        },
    })


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _tls(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post_events(url: str, key: str, channel: str, payloads: list, verify) -> tuple[int, dict]:
    """POST stringified ``payloads`` to ``channel``; return the status and the decoded answer."""
    data = json.dumps({"channel": channel, "events": [json.dumps(p) for p in payloads]}).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def _namespaces(appsync, api_id: str) -> set[str]:
    names, token = set(), None
    while True:
        page = appsync.list_channel_namespaces(apiId=api_id, **({"nextToken": token} if token else {}))
        names |= {n["name"] for n in page.get("channelNamespaces", [])}
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The host a stack reads through Fn::GetAtt Dns.Http is the Event API's publish endpoint: it
    refuses events for a namespace the template does not declare, and accepts the same publish once
    an update declares it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-api.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/publish-http.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack_name = ctx.unique_name("sim2real-xsvc-evdns-")
    api_name = ctx.unique_name("sim2real-xsvc-evdns-api-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(api_name, ["lobby"]),
        Tags=[{"Key": "sim2real", "Value": "dns-http"}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _settle(cfn, stack_id, 300.0)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    out = _outputs(cfn, stack_id)
    api = appsync.get_api(apiId=out["Id"])["api"]
    assert out["HttpHost"] == api["dns"]["HTTP"], (
        f"Fn::GetAtt Dns.Http gave {out['HttpHost']!r}, GetApi dns.HTTP is {api['dns'].get('HTTP')!r}"
    )
    publish_url = ctx.endpoint_url(out["HttpHost"]) + "/event"

    code, answer = _post_events(publish_url, out["Key"], "lobby/door", [{"n": 1}], ctx.http_verify)
    assert code == 200, f"publish to the declared namespace answered {code}: {answer!r}"
    assert [s["index"] for s in answer.get("successful", [])] == [0] and answer.get("failed") == [], (
        f"publish to the declared namespace was not accepted whole: {answer!r}"
    )

    code, answer = _post_events(publish_url, out["Key"], "attic/door", [{"n": 2}], ctx.http_verify)
    # The refusal carries an error type and no message text.
    assert (code, answer) == (401, {"errors": [{"errorType": "UnauthorizedException"}]}), (
        f"publish to an undeclared namespace answered {code} with {answer!r}"
    )
    assert "attic" not in _namespaces(appsync, out["Id"]), (
        "a refused publish left a namespace named 'attic' on the API"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_body(api_name, ["lobby", "attic"]))
    status = _settle(cfn, stack_id, 300.0)
    assert status == "UPDATE_COMPLETE", f"stack update ended {status!r}, expected UPDATE_COMPLETE"
    assert _outputs(cfn, stack_id)["HttpHost"] == out["HttpHost"], (
        "declaring a namespace changed the API's Dns.Http attribute"
    )
    code, answer = _post_events(publish_url, out["Key"], "attic/door", [{"n": 2}], ctx.http_verify)
    assert code == 200 and [s["index"] for s in answer.get("successful", [])] == [0], (
        f"after the update declared 'attic', the same publish answered {code}: {answer!r}"
    )

    _drop_stack(cfn, stack_id)
    try:
        appsync.get_api(apiId=out["Id"])
    except ClientError as err:
        got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    else:
        raise AssertionError("GetApi still answered for the API after its stack was deleted")
    assert got == ("NotFoundException", "API not found."), f"GetApi after stack delete raised {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
