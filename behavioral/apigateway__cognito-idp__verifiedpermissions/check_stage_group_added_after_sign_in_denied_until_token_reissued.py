"""stage-group-added-after-sign-in-denied-until-token-reissued."""
from __future__ import annotations

import base64
import io
import json
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-group-added-after-sign-in-denied-until-token-reissued"
GROUP = "authorization"
SERVICES = ["apigateway", "cognito-idp", "verifiedpermissions"]

_NS = "MyApi"
_STAGE = "prod"
_DENY_BODY = {
    "Message": "User is not authorized to access this resource with an explicit deny"
    " in an identity-based policy"
}

# The authorizer names the action as the lowercased verb, a space and the resource path.
_AUTHORIZER_SRC = '''
import os
import boto3

avp = boto3.client("verifiedpermissions")


def handler(event, context):
    arn = event["methodArn"]
    verb, *path = arn.split(":", 5)[5].split("/")[2:]
    token = event["authorizationToken"]
    if token.startswith("Bearer "):
        token = token[len("Bearer "):]
    answer = avp.is_authorized_with_token(
        policyStoreId=os.environ["POLICY_STORE"],
        identityToken=token,
        action={"actionType": "MyApi::Action", "actionId": verb.lower() + " /" + "/".join(path)},
        resource={"entityType": "MyApi::Application", "entityId": "MyApi"},
    )
    effect = "Allow" if answer["decision"] == "ALLOW" else "Deny"
    return {
        "principalId": "caller",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": effect, "Resource": arn}],
        },
    }
'''


def _drop(fn, *gone_codes):
    """Teardown: the listed codes mean already deleted; any other failure raises."""
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_it


def _reap_log_group(logs, name, reads=3, budget_s=60.0):
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(2)


def _once_visible(call):
    """A just-created policy store answers not-found for a moment; retry at most ten times."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(1.5 ** attempt, 8))
    raise AssertionError("unreachable")


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("authorizer.py", source)
    return buf.getvalue()


def _sign_in(idp, pool_id, client_id, user, password):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]


def _call(ctx, url, token):
    r = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=30,
                     verify=ctx.http_verify)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, r.text


def _await(ctx, url, token, budget_s=180.0):
    """Repeat the GET until three answers in a row are 200: the authorizer's role, the function
    and the new policy all become usable some time after they are created."""
    left = ctx.time_left()
    stop = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 90, 10)))
    streak = 0
    while True:
        status, body = _call(ctx, url, token)
        streak = streak + 1 if status == 200 else 0
        if streak == 3:
            return body
        if time.monotonic() > stop:
            raise AssertionError(f"GET {url.rsplit('/', 1)[-1]} never settled at 200: {status} {body!r:.300}")
        if status != 200:
            time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Group membership reaches the Cedar decision only through the token's cognito:groups claim:
    a user added to the permitted group after signing in stays denied at the stage with that token
    and is allowed with a token issued after the change.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-stores-api-userpool.html
    """
    idp = ctx.client("cognito-idp")
    avp = ctx.client("verifiedpermissions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    apigw = ctx.client("apigateway")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-late-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    pool_arn = f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="api-callers", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    group = "readers"
    idp.create_group(UserPoolId=pool_id, GroupName=group)
    password = f"Pw1!{secrets.token_urlsafe(12)}"
    member, joiner = f"member-{secrets.token_hex(4)}", f"joiner-{secrets.token_hex(4)}"
    for name in (member, joiner):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=password, Permanent=True)
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=member, GroupName=group)

    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"}, deletionProtection="DISABLED",
        description=ctx.unique_name("sim2real-xsvc-late-store-"), tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_store(policyStoreId=store_id), "ResourceNotFoundException"))
    _once_visible(lambda: avp.create_identity_source(
        policyStoreId=store_id, principalEntityType=f"{_NS}::User",
        configuration={"cognitoUserPoolConfiguration": {
            "userPoolArn": pool_arn, "clientIds": [client_id],
            "groupConfiguration": {"groupEntityType": f"{_NS}::UserGroup"},
        }},
    ))
    statement = (
        f'permit(principal in {_NS}::UserGroup::"{pool_id}|{group}", '
        f'action == {_NS}::Action::"get /users", resource);'
    )
    _once_visible(lambda: avp.create_policy(
        policyStoreId=store_id, definition={"static": {"statement": statement}}))

    role = ctx.unique_name("sim2real-xsvc-late-fn-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="decide", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "verifiedpermissions:IsAuthorizedWithToken",
            "Resource": f"arn:aws:verifiedpermissions::{ctx.account}:policy-store/{store_id}"}]}))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="decide"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-late-auth-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="authorizer.handler",
                Code={"ZipFile": _zip(_AUTHORIZER_SRC)}, Timeout=15, Tags={"sim2real": CHECK},
                Environment={"Variables": {"POLICY_STORE": store_id}},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_drop(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-late-api-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="apigw-authorizer", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/*",
    )
    auth_id = apigw.create_authorizer(
        restApiId=api_id, name="avp", type="TOKEN", identitySource="method.request.header.Authorization",
        authorizerUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
        authorizerResultTtlInSeconds=0,
    )["id"]
    root = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]
    for part in ("users",):
        rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        where = {"restApiId": api_id, "resourceId": rid, "httpMethod": "GET"}
        apigw.put_method(**where, authorizationType="CUSTOM", authorizerId=auth_id)
        apigw.put_integration(**where, type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(**where, statusCode="200")
        apigw.put_integration_response(**where, statusCode="200", selectionPattern="",
                                       responseTemplates={"application/json": json.dumps({"path": part})})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    url = f"{base}/users"
    member_token = _sign_in(idp, pool_id, client_id, member, password)
    assert _await(ctx, url, member_token) == {"path": "users"}, "the member's GET /users body differed"

    stale = _sign_in(idp, pool_id, client_id, joiner, password)
    assert "cognito:groups" not in json.loads(_b64url(stale.split(".")[1])), "a group claim preceded the join"
    status, body = _call(ctx, url, stale)
    assert (status, body) == (403, _DENY_BODY), f"a non-member's GET /users answered {status} {body!r:.300}"

    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=joiner, GroupName=group)
    listed = idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=joiner)["Groups"]
    assert [g["GroupName"] for g in listed] == [group], f"directory groups after the join: {listed!r}"
    status, body = _call(ctx, url, stale)
    assert (status, body) == (403, _DENY_BODY), (
        f"the token issued before the join answered {status} {body!r:.300} once the directory listed the group")

    fresh = _sign_in(idp, pool_id, client_id, joiner, password)
    claim = json.loads(_b64url(fresh.split(".")[1])).get("cognito:groups")
    assert claim == [group], f"the reissued token's groups claim was {claim!r}"
    assert _await(ctx, url, fresh) == {"path": "users"}, "the reissued token's GET /users body differed"

    status, body = _call(ctx, url, stale)
    assert (status, body) == (403, _DENY_BODY), f"the old token answered {status} {body!r:.300} at the end"


def _b64url(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
