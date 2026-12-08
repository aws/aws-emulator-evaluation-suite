"""create-rest-api-policy-explicit-deny-refuses-signed-invoke-until-replaced."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

_ID = re.compile(r"[a-z0-9]{10}")
_RESOURCE_ID = re.compile(r"[a-z0-9]{6,10}")
_PRINCIPAL = re.compile(r"arn:aws:(?:sts|iam)::\d{12}:[\w+=,.@/-]+")

CHECK = "create-rest-api-policy-explicit-deny-refuses-signed-invoke-until-replaced"
GROUP = "resource-policy"
SERVICES = ["apigateway"]


def _delete_api(ag, api_id):
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    pause = 2.0
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _statement(effect, principal, resource):
    return {"Effect": effect, "Principal": {"AWS": principal},
            "Action": "execute-api:Invoke", "Resource": resource}


def _signer(ctx):
    """The run's signing keys, as handed to the check's own tools."""
    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), (
        "the run supplied no signing keys"
    )
    return Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )


def _signed_get(ctx, creds, url):
    """A signed execute-api GET: (status, body text), status None while the host is unreachable."""
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    try:
        resp = requests.get(url, headers=dict(req.headers.items()), timeout=20,
                            verify=ctx.http_verify)
    except requests.ConnectionError as exc:
        # A new API's host can take a moment to resolve; the status None says so.
        return None, f"unreachable: {type(exc).__name__}"
    return resp.status_code, resp.text


def _until(probe, accept, what, ctx, budget_s=180.0):
    """Repeat ``probe()`` with backoff until ``accept`` holds for its result; raise at the bound."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    pause = 1.0
    while True:
        result = probe()
        if accept(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last status {result[0]!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _denial_shape(message, caller, resource):
    """The denial with its caller and resource ARN swapped for placeholders once each is matched."""
    assert _PRINCIPAL.fullmatch(caller), "the caller identity is not an IAM or STS principal ARN"
    assert message.count(caller) == 1, "the denial does not name the signing principal once"
    assert message.count(resource) == 1, "the denial does not name the refused resource ARN once"
    return message.replace(caller, "<caller>").replace(resource, "<resource>")


def _mock_get(ag, api_id, resource_id, label):
    """An AWS_IAM GET answered by a MOCK integration with a body naming ``label``."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"path": label})},
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A policy given to CreateRestApi is stored with its shorthand expanded to the API's ARN, and
    its explicit Deny refuses a signed same-account GET the identity allows, until the policy is
    replaced and the API redeployed.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-control-access-policy-language-overview.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-authorization-flow.html
    """
    ag = ctx.client("apigateway")
    owner = f"arn:aws:iam::{ctx.account}:root"
    policy = {"Version": "2012-10-17", "Statement": [
        _statement("Allow", owner, "execute-api:/*"),
        _statement("Deny", owner, "execute-api:/*/GET/sealed"),
    ]}
    created = ag.create_rest_api(
        name=ctx.unique_name("sim2real-cpolicy-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy),
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    assert _ID.fullmatch(api_id), f"CreateRestApi minted an id of length {len(api_id)}, not 10"

    arn_base = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
    raw = ag.get_rest_api(restApiId=api_id).get("policy")
    assert raw, "GetRestApi returned no policy for an API created with one"
    stored = json.loads(raw.replace('\\"', '"'))
    effects = {s["Effect"]: s["Resource"] for s in stored["Statement"]}
    assert effects == {"Allow": f"{arn_base}/*", "Deny": f"{arn_base}/*/GET/sealed"}, (
        f"the stored policy's resources by effect were {sorted(effects.items())!r}, expected the "
        f"shorthand expanded onto the API's own ARN"
    )

    root = created["rootResourceId"]
    open_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="open")["id"]
    sealed_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="sealed")["id"]
    for rid in (root, open_id, sealed_id):
        assert _RESOURCE_ID.fullmatch(rid), f"a resource id of length {len(rid)} is mis-shaped"
    _mock_get(ag, api_id, open_id, "open")
    _mock_get(ag, api_id, sealed_id, "sealed")
    stage = "policy"
    ag.create_deployment(restApiId=api_id, stageName=stage)

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    creds = _signer(ctx)
    base = ctx.api_url(api_id, stage)
    # fixed-wait: a new API's execute-api host is published with no signal to poll, and a lookup
    # made before it exists is cached as a miss, so the first dial waits for publication.
    time.sleep(20)
    status, text = _until(lambda: _signed_get(ctx, creds, f"{base}/open"),
                          lambda r: r[0] == 200, "a signed GET of /open to be served", ctx)
    assert json.loads(text) == {"path": "open"}, f"/open served {text!r}"

    status, text = _signed_get(ctx, creds, f"{base}/sealed")
    # The denial names the resource with all but the last four digits of its account masked.
    masked = ctx.account[-4:].rjust(len(ctx.account), "*")
    resource = f"arn:aws:execute-api:{ctx.region}:{masked}:{api_id}/{stage}/GET/sealed"
    message = json.loads(text).get("Message") if status == 403 else None
    got = _denial_shape(message, caller, resource) if message else None
    assert (status, got) == (403, "User: <caller> is not authorized to perform: execute-api:Invoke"
                                  " on resource: <resource> with an explicit deny in a"
                                  " resource-based policy"), (
        f"a signed GET of the denied path answered {status} "
        f"{got or text.replace(caller, '<caller>')[:200]!r}, expected 403 with the explicit-deny message naming the caller and the masked resource ARN"
    )
    assert '"sealed"' not in text, "the denied request reached the integration"

    ag.update_rest_api(restApiId=api_id, patchOperations=[{
        "op": "replace", "path": "/policy",
        "value": json.dumps({"Version": "2012-10-17",
                             "Statement": [_statement("Allow", owner, "execute-api:/*")]}),
    }])
    ag.create_deployment(restApiId=api_id, stageName=stage)
    status, text = _until(lambda: _signed_get(ctx, creds, f"{base}/sealed"),
                          lambda r: r[0] == 200,
                          "the same signed GET of /sealed to be served once the Deny is gone", ctx)
    assert json.loads(text) == {"path": "sealed"}, f"/sealed served {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
