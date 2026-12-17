"""jwt-authorizer-payload-swapped-under-original-signature-rejected."""

from __future__ import annotations

import base64
import json
import re
import secrets
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jwt-authorizer-payload-swapped-under-original-signature-rejected"
GROUP = "auth"
SERVICES = ["apigatewayv2", "cognito-idp", "iam", "sqs"]

_MARK = {"sim2real": CHECK}
_NONCE = "x-request-nonce"
_ROUTE = "POST /orders"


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


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64url(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _claims(token: str) -> dict:
    return json.loads(_unb64url(token.split(".")[1]))


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url, token, nonce):
    """(status, body text) of a POST carrying ``token`` as a bearer and ``nonce`` as a header."""
    req = urllib.request.Request(
        url,
        data=b"{}",
        method="POST",
        headers={"Authorization": f"Bearer {token}", _NONCE: nonce, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _drain(sqs, queue_url):
    """Bodies of the messages the queue hands out now, each deleted once read."""
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _await_body(ctx, sqs, queue_url, nonce, cap_s=60.0):
    """Seconds until a message whose body is ``nonce`` arrives, with every body seen meanwhile."""
    start = time.monotonic()
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    seen = []
    while True:
        seen += _drain(sqs, queue_url)
        if nonce in seen:
            return time.monotonic() - start, seen
        if time.monotonic() - start > budget:
            raise AssertionError(
                f"the admitted request's message never reached the queue in {budget:.0f}s "
                f"({len(seen)} other message(s) seen)"
            )
        time.sleep(1)


def _absent_for(sqs, queue_url, latency_s):
    """Every body the queue hands out over max(10 s, 3 x latency)."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen = []
    while True:
        seen += _drain(sqs, queue_url)
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _admitted(ctx, url, token):
    """POST the genuine token until the route is live and its role usable: (nonce, body)."""
    status, text = None, ""
    for attempt in range(10):
        nonce = uuid.uuid4().hex
        status, text = _post(ctx, url, token, nonce)
        if status == 200:
            return nonce, text
        # A fresh $default deployment answers 404 and a fresh role 500 until each is in effect.
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"the genuine ID token was never admitted; last answer {status}: {text[:200]!r}")


def _queue(ctx):
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-jwtpay-")
    url = sqs.create_queue(QueueName=name, tags=_MARK)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert url.endswith(f"/{name}"), f"QueueUrl must end with the queue name, got length {len(url)}"
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{ctx.region}:\d{{12}}:{name}", arn), (
        f"QueueArn must be this queue's ARN, got a value of length {len(arn)}"
    )
    return url, arn


def _send_role(ctx, queue_arn):
    """A role API Gateway assumes, allowed only sqs:SendMessage on the check's queue."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-jwtpay-")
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
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::\d{{12}}:role/{name}", role["Arn"]), (
        f"the role ARN must name the role, got a value of length {len(role['Arn'])}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-to-own-queue", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-to-own-queue"),
            "NoSuchEntity",
        )
    )
    return role["Arn"]


def _id_token(ctx):
    """(pool id, client id, ID token) for a user of the check's own pool."""
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-jwtpay-"),
        UserPoolTags=_MARK,
        AutoVerifiedAttributes=["email"],
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{ctx.region}_[0-9A-Za-z]+", pool_id), (
        f"the user pool id must be <region>_<suffix>, got a value of length {len(pool_id)}"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="orders-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{26}", client_id), (
        f"the app client id must be 26 lowercase alphanumerics, got a value of length {len(client_id)}"
    )
    username = "jane-doe"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": "jane.doe@example.com"},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    password = f"Aa1!{secrets.token_urlsafe(18)}"
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    return pool_id, client_id, auth["IdToken"]


def _http_api(ctx, issuer, client_id, role_arn, queue_url):
    """An HTTP API whose JWT-authorized route sends the nonce header to the queue."""
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(Name=ctx.unique_name("sim2real-jwtpay-"), ProtocolType="HTTP", Tags=_MARK)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"ApiId must be 10 lowercase alphanumerics, got a value of length {len(api_id)}"
    )
    authorizer_id = agw.create_authorizer(
        ApiId=api_id,
        Name="cognito-id-token",
        AuthorizerType="JWT",
        IdentitySource=["$request.header.Authorization"],
        JwtConfiguration={"Issuer": issuer, "Audience": [client_id]},
    )["AuthorizerId"]
    assert re.fullmatch(r"[a-z0-9]+", authorizer_id), "AuthorizerId must be lowercase alphanumeric"
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-SendMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={"QueueUrl": queue_url, "MessageBody": f"$request.header.{_NONCE}"},
    )["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integration_id), "IntegrationId must be 7 lowercase alphanumerics"
    agw.create_route(
        ApiId=api_id,
        RouteKey=_ROUTE,
        AuthorizationType="JWT",
        AuthorizerId=authorizer_id,
        Target=f"integrations/{integration_id}",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    return f"{ctx.stage_url(api['ApiEndpoint'], '$default').rstrip('/')}/orders"


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """A JWT authorizer trusting a Cognito pool admits its genuine ID token, but refuses 401
    {"message":"Unauthorized"} the same token with a re-encoded payload (new sub and email) under
    the original header and signature, and that request never reaches the integration.
    """
    sqs = ctx.client("sqs")
    queue_url, queue_arn = _queue(ctx)
    role_arn = _send_role(ctx, queue_arn)
    pool_id, client_id, token = _id_token(ctx)
    claims = _claims(token)
    issuer = claims.get("iss", "")
    assert issuer.endswith(f"/{pool_id}") and claims.get("aud") == client_id, (
        f"the ID token must name its pool as iss and its client as aud, got iss of length "
        f"{len(issuer)} and aud matching={claims.get('aud') == client_id}"
    )
    url = _http_api(ctx, issuer, client_id, role_arn, queue_url)

    # Positive control: the genuine token is served 200 and its request reaches the queue.
    good_nonce, _ = _admitted(ctx, url, token)
    latency, _ = _await_body(ctx, sqs, queue_url, good_nonce)

    head, _, signature = token.split(".")
    swapped = dict(claims, sub=str(uuid.uuid4()), email="john.doe@example.com")
    forged = ".".join((head, _b64url(json.dumps(swapped, separators=(",", ":")).encode()), signature))
    forged_claims = _claims(forged)
    changed = sorted(k for k in set(claims) | set(forged_claims) if claims.get(k) != forged_claims.get(k))
    assert changed == ["email", "sub"] and forged.split(".")[0::2] == [head, signature], (
        f"the forged token must differ from the genuine one only in sub and email, changed {changed!r}"
    )

    forged_nonce = uuid.uuid4().hex
    status, text = _post(ctx, url, forged, forged_nonce)
    assert status == 401, f"a token whose payload no longer matches its signature must get 401, got {status}"
    try:
        body = json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the 401 body must be JSON, got {text[:200]!r}") from exc
    assert body == {"message": "Unauthorized"}, f"the 401 body must be {{'message': 'Unauthorized'}}, got {body!r}"

    seen = _absent_for(sqs, queue_url, latency)
    assert forged_nonce not in seen, "the refused request still reached the integration's queue"

    # The genuine token is still admitted after the refusal, and its request is delivered.
    again_nonce = uuid.uuid4().hex
    status, text = _post(ctx, url, token, again_nonce)
    assert status == 200, f"the genuine token must still be admitted after the refusal, got {status}"
    _, later = _await_body(ctx, sqs, queue_url, again_nonce)
    assert forged_nonce not in later, "the refused request's message arrived late at the queue"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
