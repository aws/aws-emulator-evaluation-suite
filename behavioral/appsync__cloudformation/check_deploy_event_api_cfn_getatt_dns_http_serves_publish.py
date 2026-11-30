"""deploy-event-api-cfn-getatt-dns-http-serves-publish."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-api-cfn-getatt-dns-http-serves-publish"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

# REVIEW_IN_PROGRESS is deliberately absent: a stack there has not run yet.
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

# Hosts a template might try to impose; the service publishes its own.
_WRITTEN_DNS = {"Http": "publish.events.example.com", "Realtime": "live.events.example.com"}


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


def _template(name: str) -> str:
    key_auth = [{"AuthType": "API_KEY"}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Events": {
                "Type": "AWS::AppSync::Api",
                "Properties": {
                    "Name": name,
                    "Dns": _WRITTEN_DNS,
                    "EventConfig": {
                        "AuthProviders": key_auth,
                        "ConnectionAuthModes": key_auth,
                        "DefaultPublishAuthModes": key_auth,
                        "DefaultSubscribeAuthModes": key_auth,
                    },
                    "Tags": [{"Key": "sim2real", "Value": name}],
                },
            },
            "Feed": {
                "Type": "AWS::AppSync::ChannelNamespace",
                "Properties": {"ApiId": {"Fn::GetAtt": ["Events", "ApiId"]}, "Name": "feed"},
            },
        },
        "Outputs": {
            "Id": {"Value": {"Fn::GetAtt": ["Events", "ApiId"]}},
            "Http": {"Value": {"Fn::GetAtt": ["Events", "Dns.Http"]}},
            "Realtime": {"Value": {"Fn::GetAtt": ["Events", "Dns.Realtime"]}},
        },
    })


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Dns of an AWS::AppSync::Api is read-only: hosts written in the template are not used, and
    GetAtt Dns.Http and Dns.Realtime are the hosts AppSync reports, the HTTP one accepting a publish.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack = ctx.unique_name("sim2real-xsvc-dns-")
    api_name = ctx.unique_name("sim2real-xsvc-dns-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(api_name),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack settled at {status!r}, expected CREATE_COMPLETE"

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    dns = appsync.get_api(apiId=outputs["Id"])["api"]["dns"]
    assert sorted(dns) == ["HTTP", "REALTIME"], f"GetApi dns has keys {sorted(dns)!r}"
    assert (outputs["Http"], outputs["Realtime"]) == (dns["HTTP"], dns["REALTIME"]), (
        f"GetAtt Dns.Http/Dns.Realtime {outputs['Http']!r}/{outputs['Realtime']!r} differ from "
        f"GetApi dns {dns!r}"
    )
    assert outputs["Http"] != _WRITTEN_DNS["Http"], "GetAtt Dns.Http is the host the template wrote"
    assert outputs["Realtime"] != _WRITTEN_DNS["Realtime"], (
        "GetAtt Dns.Realtime is the host the template wrote"
    )
    assert outputs["Http"] != outputs["Realtime"], "the HTTP and real-time hosts are the same"

    key_id = appsync.create_api_key(apiId=outputs["Id"], description="sim2real-xsvc-dns")["apiKey"]["id"]
    ctx.on_cleanup(lambda: _drop_key(appsync, outputs["Id"], key_id))
    url, route = ctx.endpoint_route(outputs["Http"])
    code, body = _post_events(
        url, {**route, "x-api-key": key_id}, "feed/orders",
        [{"order": 1}, {"order": 2}], ctx.http_verify,
    )
    assert code == 200, f"publishing through GetAtt Dns.Http answered {code}: {body!r}"
    assert body["failed"] == [], f"events were refused: {body['failed']!r}"
    assert sorted(e["index"] for e in body["successful"]) == [0, 1], (
        f"accepted event indexes {body['successful']!r}, expected 0 and 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
