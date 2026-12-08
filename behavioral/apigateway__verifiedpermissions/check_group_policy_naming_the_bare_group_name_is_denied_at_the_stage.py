"""group-policy-naming-the-bare-group-name-is-denied-at-the-stage."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-policy-naming-the-bare-group-name-is-denied-at-the-stage"
GROUP = "authorization"
SERVICES = ["apigateway", "verifiedpermissions"]

_NS = "Bookshop"
_GROUP = "stockers"
_STAGE = "v1"
_DENY_BODY = {"Message": "User is not authorized to access this resource with an explicit deny in an identity-based policy"}

# The authorizer names the Cedar action as the lowercased verb, a space, and the resource template
# API Gateway reports for the matched route.
_AUTHORIZER_SRC = '''
import boto3

STORE = "__STORE__"
avp = boto3.client("verifiedpermissions")


def handler(event, context):
    headers = event.get("headers") or {}
    token = headers.get("Authorization", "")
    if token.startswith("Bearer "):
        token = token[len("Bearer "):]
    action = event["httpMethod"].lower() + " " + event["resource"]
    out = avp.is_authorized_with_token(
        policyStoreId=STORE, identityToken=token,
        action={"actionType": "__NS__::Action", "actionId": action},
        resource={"entityType": "__NS__::Application", "entityId": "bookshop"})
    effect = "Allow" if out["decision"] == "ALLOW" else "Deny"
    return {
        "principalId": out.get("principal", {}).get("entityId", "unknown"),
        "policyDocument": {"Version": "2012-10-17", "Statement": [
            {"Action": "execute-api:Invoke", "Effect": effect, "Resource": event["methodArn"]}]},
        "context": {"action": action},
    }
'''

_ECHO = '{"principal": "$context.authorizer.principalId", "action": "$context.authorizer.action"}'


def _undo(fn, *missing):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _go


def _drop_api(apigw, api_id):
    """DeleteRestApi is throttled per account; back off a bounded number of times."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(20, 2 ** (attempt + 1)))


def _drop_role(iam, name):
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _after_store(call, attempts=8):
    """A new policy store briefly answers not-found to its own sub-resource calls."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
            time.sleep(min(8, 2 ** attempt))
    raise AssertionError("unreachable")


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("authz.py", source)
    return buf.getvalue()


def _create_function(lam, name, role_arn, code):
    """CreateFunction, retried while a role made moments ago is not yet assumable by Lambda."""
    for attempt in range(8):
        try:
            return lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                       Handler="authz.handler", Code={"ZipFile": code},
                                       Timeout=15, Tags={"sim2real": CHECK})["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(10, 2 ** (attempt + 1)))
    raise AssertionError("unreachable")


def _id_token(idp, pool_id, client_id, user, password):
    out = idp.admin_initiate_auth(UserPoolId=pool_id, ClientId=client_id,
                                  AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                                  AuthParameters={"USERNAME": user, "PASSWORD": password})
    return out["AuthenticationResult"]["IdToken"]


def _call(ctx, method, url, token):
    resp = requests.request(method, url, headers={"Authorization": f"Bearer {token}"},
                            verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _until(ctx, method, url, token, want, budget_s=150.0):
    """Poll the stage until it answers ``want`` (DNS, deploy and the role's grant settle)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status, text = _call(ctx, method, url, token)
        except requests.ConnectionError as exc:
            # A just-created API's host name takes a moment to resolve.
            status, text = None, str(exc)
        if status == want:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"{method} {url.rsplit('/', 2)[-2:]} never answered {want}: "
                                 f"{status} {text[:300]!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A user pool group reaches Cedar as UserGroup "<userPoolId>|<group>": a permit naming the bare
    group name denies a member at the stage, and the pool-qualified name admits the same token.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-authorization-with-avp.html
    """
    apigw = ctx.client("apigateway")
    avp = ctx.client("verifiedpermissions")
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-avpgrp-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="bookshop-desk", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.create_group(UserPoolId=pool_id, GroupName=_GROUP)
    password = f"Pw-{secrets.token_hex(12)}-B2!"
    idp.admin_create_user(UserPoolId=pool_id, Username="stocker", MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username="stocker", Password=password,
                                Permanent=True)
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username="stocker", GroupName=_GROUP)

    store = avp.create_policy_store(validationSettings={"mode": "OFF"},
                                    description=ctx.unique_name("sim2real-xsvc-avpgrp-"))
    store_id, store_arn = store["policyStoreId"], store["arn"]
    ctx.on_cleanup(_undo(lambda: avp.delete_policy_store(policyStoreId=store_id),
                         "ResourceNotFoundException"))
    _after_store(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=f"{_NS}::User",
        configuration={"cognitoUserPoolConfiguration": {
            "userPoolArn": pool["Arn"], "clientIds": [client_id],
            "groupConfiguration": {"groupEntityType": f"{_NS}::UserGroup"}}}))

    def permit(group_id, action):
        return _after_store(lambda: avp.create_policy(policyStoreId=store_id, definition={"static": {
            "description": f"{group_id} may {action}",
            "statement": (f'permit (principal in {_NS}::UserGroup::"{group_id}", '
                          f'action == {_NS}::Action::"{action}", resource);'),
        }}))["policyId"]

    # Both permits exist before any request: the qualified one is the twin control.
    permit(f"{pool_id}|{_GROUP}", "get /orders")
    bare_id = permit(_GROUP, "get /stock")

    role = ctx.unique_name("sim2real-xsvc-avpgrp-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                "Principal": {"Service": "lambda.amazonaws.com"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="ask-avp", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": store_arn,
                                                "Action": "verifiedpermissions:IsAuthorizedWithToken"}]}))

    fn = ctx.unique_name("sim2real-xsvc-avpgrp-")
    source = _AUTHORIZER_SRC.replace("__STORE__", store_id).replace("__NS__", _NS)
    fn_arn = _create_function(lam, fn, role_arn, _zip(source))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-avpgrp-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    auth_id = apigw.create_authorizer(
        restApiId=api_id, name="avp-groups", type="REQUEST",
        identitySource="method.request.header.Authorization", authorizerResultTtlInSeconds=0,
        authorizerUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                      f"{fn_arn}/invocations",
    )["id"]
    lam.add_permission(FunctionName=fn, StatementId="apigw-authorizer", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/{auth_id}")

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    for part in ("orders", "stock"):
        res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        apigw.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                         authorizationType="CUSTOM", authorizerId=auth_id)
        apigw.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
                              requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                  statusCode="200")
        apigw.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                       statusCode="200",
                                       responseTemplates={"application/json": _ECHO})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    token = _id_token(idp, pool_id, client_id, "stocker", password)
    base = ctx.api_url(api_id, _STAGE)

    control = json.loads(_until(ctx, "GET", f"{base}/orders", token, 200))
    assert control["action"] == "get /orders", f"the qualified-group route admitted {control!r}"

    status, text = _call(ctx, "GET", f"{base}/stock", token)
    assert (status, json.loads(text)) == (403, _DENY_BODY), (
        f"GET /stock under a permit naming the bare group answered {status} {text[:300]!r}"
    )
    direct = avp.is_authorized_with_token(
        policyStoreId=store_id, identityToken=token,
        action={"actionType": f"{_NS}::Action", "actionId": "get /stock"},
        resource={"entityType": f"{_NS}::Application", "entityId": "bookshop"})
    assert (direct["decision"], direct["determiningPolicies"]) == ("DENY", []), (
        f"the bare-group permit decided {direct['decision']!r} by {direct['determiningPolicies']!r}"
    )
    kept = avp.get_policy(policyStoreId=store_id, policyId=bare_id)
    assert kept["definition"]["static"]["statement"].count(f'UserGroup::"{_GROUP}"') == 1, (
        "the bare-group permit is no longer stored as written"
    )

    avp.delete_policy(policyStoreId=store_id, policyId=bare_id)
    permit(f"{pool_id}|{_GROUP}", "get /stock")
    restored = json.loads(_until(ctx, "GET", f"{base}/stock", token, 200))
    assert restored["action"] == "get /stock", f"the qualified permit admitted {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
