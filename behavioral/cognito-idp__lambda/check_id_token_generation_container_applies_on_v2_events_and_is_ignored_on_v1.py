"""id-token-generation-container-applies-on-v2-events-and-is-ignored-on-v1."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "id-token-generation-container-applies-on-v2-events-and-is-ignored-on-v1"
GROUP = "trigger-event-version"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Sim2real-Signin-7!"
_REPLY = {
    "claimsAndScopeOverrideDetails": {
        "idTokenGeneration": {"claimsToAddOrOverride": {"plan_label": "gold"}}
    }
}
_HANDLER = (
    "import json\n"
    f"REPLY = json.loads({json.dumps(json.dumps(_REPLY))})\n"
    "def handler(event, context):\n"
    "    event['response'] = REPLY\n"
    "    return event\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _payload(jwt: str) -> dict:
    """The claims segment of a compact JWT."""
    seg = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _function(ctx, iam, lam, name: str) -> str:
    """A trigger function on a role with no permissions; returns its ARN once Active."""
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    partition = arn.split(":")[1]
    lam.add_permission(
        FunctionName=name, StatementId="cognito-trigger", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:cognito-idp:{ctx.region}:{ctx.account}:userpool/*",
    )
    return arn


def _sign_in(ctx, idp, fn_arn: str, version: str) -> tuple[dict, str]:
    """A pool whose trigger sends ``version`` events; the ID token claims and the user's sub."""
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-pt-"), UserPoolTier="ESSENTIALS",
        LambdaConfig={"PreTokenGenerationConfig": {"LambdaArn": fn_arn, "LambdaVersion": version}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    client = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.admin_create_user(UserPoolId=pool, Username="member", MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username="member", Password=_SECRET,
                                Permanent=True)
    sub = next(a["Value"] for a in idp.admin_get_user(UserPoolId=pool, Username="member")
               ["UserAttributes"] if a["Name"] == "sub")
    result = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "member", "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    return _payload(result["IdToken"]), sub


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A pre token generation reply's idTokenGeneration claims reach the ID token when the pool
    sends V2_0 events, and the same reply leaves the ID token unchanged when it sends V1_0 events.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp, lam, iam = ctx.client("cognito-idp"), ctx.client("lambda"), ctx.client("iam")
    fn_arn = _function(ctx, iam, lam, ctx.unique_name("sim2real-xsvc-ptid-"))

    v2_claims, v2_sub = _sign_in(ctx, idp, fn_arn, "V2_0")
    assert v2_claims.get("sub") == v2_sub, (
        f"V2_0 ID token sub {v2_claims.get('sub')!r} is not the user's sub {v2_sub!r}"
    )
    assert v2_claims.get("plan_label") == "gold", (
        f"V2_0 ID token plan_label is {v2_claims.get('plan_label')!r}, expected 'gold'; "
        f"claims {sorted(v2_claims)!r}"
    )

    v1_claims, v1_sub = _sign_in(ctx, idp, fn_arn, "V1_0")
    assert v1_claims.get("sub") == v1_sub, (
        f"V1_0 ID token sub {v1_claims.get('sub')!r} is not the user's sub {v1_sub!r}"
    )
    assert "plan_label" not in v1_claims, (
        f"V1_0 ID token carries plan_label={v1_claims.get('plan_label')!r} from a V2-only container"
    )
    assert v1_claims.get("token_use") == "id", f"V1_0 token_use is {v1_claims.get('token_use')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
