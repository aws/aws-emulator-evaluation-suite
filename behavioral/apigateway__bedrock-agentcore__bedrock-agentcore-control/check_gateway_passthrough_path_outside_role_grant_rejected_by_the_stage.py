"""gateway-passthrough-path-outside-role-grant-rejected-by-the-stage."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-passthrough-path-outside-role-grant-rejected-by-the-stage"
GROUP = "gateway-targets"
SERVICES = ["apigateway", "bedrock-agentcore", "bedrock-agentcore-control"]

_STAGE = "main"
_TARGET = "relay"


def _tolerate_absent(undo, *codes: str):
    """Cleanup wrapper: the named not-found codes mean done; anything else raises."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _wait_for(read, finished, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if finished(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled in {budget_s:.0f}s; last {seen!r}")
        time.sleep(2)


def _remove_and_confirm(delete, read, missing: str, budget_s: float) -> None:
    """Delete, then read until the not-found code comes back."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != missing:
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource remained {budget_s:.0f}s after its delete")
        time.sleep(2)


def _creds(ctx) -> Credentials:
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's tool environment holds no signing keys"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _post(ctx, url: str, creds: Credentials) -> requests.Response:
    body = json.dumps({"ask": "status"})
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"content-type": "application/json"})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    dial, extra = ctx.endpoint_route(url)
    return requests.post(dial, data=body, headers={**dict(req.headers.items()), **extra},
                         verify=ctx.http_verify, timeout=60)


def _post_until(ctx, url: str, creds: Credentials, status: int) -> requests.Response:
    """POST until the answer has ``status``; grants and the gateway's role session settle late."""
    answer = None
    for attempt in range(10):
        answer = _post(ctx, url, creds)
        if answer.status_code == status or attempt == 9:
            return answer
        time.sleep(min(2 ** attempt, 15))
    return answer


def _json_or_none(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _redacted(text: str, account: str, role: str) -> str:
    """The body with the account and role names masked, for a failure message."""
    return text.replace(account, "<account>").replace(account[-4:], "<acct4>").replace(
        role, "<role>")[:500]


def _grant(iam, role: str, partition: str, ctx, api_id: str, paths: list[str]) -> None:
    iam.put_role_policy(RoleName=role, PolicyName="stage-paths", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "execute-api:Invoke",
            "Resource": [f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}"
                         f"/{_STAGE}/POST/{p}" for p in paths]}]}))


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A passthrough target signing as the gateway role reaches only the IAM stage paths that role
    may invoke: the stage refuses an ungranted path with its 403 until the grant names it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-http-passthrough.html
    """
    ag = ctx.client("apigateway")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-grant-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]

    def drop_api() -> None:
        for attempt in range(8):
            try:
                ag.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
                time.sleep(2 ** attempt)
    ctx.on_cleanup(drop_api)
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi returned an id of length {len(api_id)} that is not ten lowercase alphanumerics"
    )
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    for leaf in ("lobby", "vault"):
        rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart=leaf)["id"]
        ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST",
                      authorizationType="AWS_IAM")
        ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
                           requestTemplates={"application/json": '{"statusCode": 200}'})
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                               statusCode="200")
        ag.put_integration_response(
            restApiId=api_id, resourceId=rid, httpMethod="POST", statusCode="200",
            responseTemplates={"application/json": '{"room": "' + leaf + '"}'})
    for attempt in range(8):
        try:
            ag.create_deployment(restApiId=api_id, stageName=_STAGE)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)

    role = ctx.unique_name("sim2real-xsvc-grantrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an Arn that is not this account's role ARN for the role's name"
    )
    partition = role_arn.split(":")[1]
    _grant(iam, role, partition, ctx, api_id, ["lobby"])
    ctx.on_cleanup(_tolerate_absent(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="stage-paths"), "NoSuchEntity"))

    gateway = None
    for attempt in range(10):
        try:
            gateway = control.create_gateway(
                name=ctx.unique_name("sim2real-xsvc-gr").replace("_", "-")[:48].rstrip("-"),
                roleArn=role_arn, authorizerType="AWS_IAM", tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # a just-created role can be refused until the service may assume it
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    gid = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _remove_and_confirm(
        lambda: control.delete_gateway(gatewayIdentifier=gid),
        lambda: control.get_gateway(gatewayIdentifier=gid), "ResourceNotFoundException", 180))
    assert re.fullmatch(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", gid), (
        f"CreateGateway returned a gatewayId of length {len(gid)} outside the GatewayId pattern"
    )
    status = _wait_for(lambda: control.get_gateway(gatewayIdentifier=gid)["status"],
                       lambda s: s not in ("CREATING", "UPDATING"), budget_s=300, what="gateway")
    assert status == "READY", f"the gateway settled at {status!r}, expected 'READY'"

    tid = control.create_gateway_target(
        gatewayIdentifier=gid, name=_TARGET,
        targetConfiguration={"http": {"passthrough": {
            "endpoint": ctx.api_url(api_id, _STAGE), "protocolType": "CUSTOM"}}},
        credentialProviderConfigurations=[{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {
                "service": "execute-api", "region": ctx.region}}}])["targetId"]
    ctx.on_cleanup(lambda: _remove_and_confirm(
        lambda: control.delete_gateway_target(gatewayIdentifier=gid, targetId=tid),
        lambda: control.get_gateway_target(gatewayIdentifier=gid, targetId=tid),
        "ResourceNotFoundException", 120))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", tid), (
        f"CreateGatewayTarget returned a targetId of length {len(tid)} that is not ten alphanumerics"
    )
    target = _wait_for(lambda: control.get_gateway_target(gatewayIdentifier=gid, targetId=tid),
                       lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
                       budget_s=300, what="target")
    assert target["status"] == "READY", (
        f"the target settled at {target['status']!r}: {target.get('statusReasons')!r}"
    )

    published = urlparse(gateway["gatewayUrl"])
    base = f"{published.scheme}://{published.netloc}/{_TARGET}"
    creds = _creds(ctx)

    lobby = _post_until(ctx, f"{base}/lobby", creds, 200)
    assert (lobby.status_code, lobby.text) == (200, '{"room": "lobby"}'), (
        f"the granted path answered {lobby.status_code} {lobby.text[:300]!r}"
    )

    vault = _post_until(ctx, f"{base}/vault", creds, 403)
    refusal = _json_or_none(vault.text)
    message = refusal.get("Message") if isinstance(refusal, dict) else None
    assert vault.status_code == 403 and isinstance(message, str) and set(refusal) == {"Message"} \
        and message.startswith("User: arn:") \
        and " is not authorized to perform: execute-api:Invoke on resource: arn:" in message \
        and message.endswith(f"/{_STAGE}/POST/vault because no identity-based policy allows the "
                             f"execute-api:Invoke action"), (
        f"the ungranted path answered HTTP {vault.status_code} "
        f"{_redacted(vault.text, ctx.account, role)!r}, expected the stage's 403 refusal"
    )
    again = _post_until(ctx, f"{base}/lobby", creds, 200)
    assert (again.status_code, again.text) == (200, '{"room": "lobby"}'), (
        f"after the refusal the granted path answered {again.status_code} {again.text[:300]!r}"
    )

    _grant(iam, role, partition, ctx, api_id, ["lobby", "vault"])
    opened = _post_until(ctx, f"{base}/vault", creds, 200)
    assert (opened.status_code, opened.text) == (200, '{"room": "vault"}'), (
        f"once the grant named the path it answered {opened.status_code} {opened.text[:300]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
