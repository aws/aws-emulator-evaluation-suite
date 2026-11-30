"""rule-selected-role-and-claim-session-tag-scope-s3-reads-denied-across-departments."""
from __future__ import annotations

import json
import secrets
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-selected-role-and-claim-session-tag-scope-s3-reads-denied-across-departments"
GROUP = "attributes-for-access-control"
SERVICES = ["cognito-identity", "cognito-idp", "iam", "s3", "sts"]

_CLAIM = "custom:dept"
_TAG = "dept"
_SESSION = "CognitoIdentityCredentials"


def _attempts(call, retry_codes, tries=10, first_wait_s=1.0):
    """``call()``, retrying only ``retry_codes`` (role trust and policy propagation) with backoff."""
    wait = first_wait_s
    for attempt in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == tries - 1:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    raise AssertionError("unreachable: the retry loop always returns or raises")


def _empty_and_delete(s3, bucket):
    """Delete every object in the check's own bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _read_error(s3, bucket, key):
    """(code, message) of a refused GetObject; a successful read raises AssertionError."""
    try:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"GetObject {key!r} was allowed and returned {len(body)} bytes")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:e2e",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An identity pool picks each user's role by a claim rule and tags the session from the same
    claim: STS reports the rule-selected or fallback role, and each session reads only the S3
    prefix named by its own tag, the other department's object being denied.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/attributes-for-access-control.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/role-based-access-control.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-abac-").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    contents = {}
    for dept in ("eng", "ops"):
        contents[dept] = f"{dept} roster {secrets.token_hex(6)}".encode()
        s3.put_object(Bucket=bucket, Key=f"{dept}/roster.txt", Body=contents[dept])

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-abac-"),
        DeletionProtection="INACTIVE",
        Schema=[{"Name": "dept", "AttributeDataType": "String", "Mutable": False,
                 "StringAttributeConstraints": {"MinLength": "1", "MaxLength": "8"}}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-xsvc-abac-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app))

    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
    identity_pool = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_abac_").replace("-", "_")[:128],
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": app,
                                   "ServerSideTokenCheck": False}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda: ci.delete_identity_pool(IdentityPoolId=identity_pool))

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": "cognito-identity.amazonaws.com"},
        "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
        "Condition": {
            "StringEquals": {"cognito-identity.amazonaws.com:aud": identity_pool},
            "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
        },
    }]})
    reader = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/${{aws:PrincipalTag/{_TAG}}}/*",
    }]})
    roles = {}
    for label in ("eng", "base"):
        name = ctx.unique_name(f"sim2real-xsvc-abac-{label}-")[:64]
        roles[label] = iam.create_role(
            RoleName=name, AssumeRolePolicyDocument=trust,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Role"]["Arn"]
        ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
        iam.put_role_policy(RoleName=name, PolicyName="tagged-prefix-read", PolicyDocument=reader)

    _attempts(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=identity_pool,
        Roles={"authenticated": roles["base"]},
        RoleMappings={f"{provider}:{app}": {
            "Type": "Rules",
            "AmbiguousRoleResolution": "AuthenticatedRole",
            "RulesConfiguration": {"Rules": [{
                "Claim": _CLAIM, "MatchType": "Equals", "Value": "eng",
                "RoleARN": roles["eng"]}]},
        }},
    ), {"InvalidParameterException"})
    ci.set_principal_tag_attribute_map(
        IdentityPoolId=identity_pool, IdentityProviderName=provider,
        UseDefaults=False, PrincipalTags={_TAG: _CLAIM},
    )
    tag_map = ci.get_principal_tag_attribute_map(
        IdentityPoolId=identity_pool, IdentityProviderName=provider)
    assert tag_map["PrincipalTags"] == {_TAG: _CLAIM} and tag_map["UseDefaults"] is False, (
        f"the stored principal-tag map is {tag_map['PrincipalTags']!r} "
        f"with UseDefaults {tag_map['UseDefaults']!r}"
    )

    people = {"ines": ("eng", "eng"), "joel": ("ops", "base")}
    for user, (dept, role_label) in people.items():
        word = "Ab3$" + secrets.token_hex(12)
        idp.admin_create_user(
            UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
            UserAttributes=[{"Name": _CLAIM, "Value": dept}],
        )
        ctx.on_cleanup(lambda u=user: idp.admin_delete_user(UserPoolId=pool_id, Username=u))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=word,
                                    Permanent=True)
        id_token = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": word},
        )["AuthenticationResult"]["IdToken"]

        logins = {provider: id_token}
        identity_id = ci.get_id(IdentityPoolId=identity_pool, Logins=logins)["IdentityId"]
        creds = _attempts(lambda: ci.get_credentials_for_identity(
            IdentityId=identity_id, Logins=logins),
            {"InvalidIdentityPoolConfigurationException"})["Credentials"]
        signed = {
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretKey"],
            "aws_session_token": creds["SessionToken"],
        }
        session_sts = ctx.client("sts", creds=signed)
        session_s3 = ctx.client("s3", creds=signed, config=Config(retries={"max_attempts": 2}))

        role_name = roles[role_label].rsplit("/", 1)[-1]
        # Freshly vended session credentials can be unknown to STS for a few seconds.
        caller = _attempts(session_sts.get_caller_identity, {"InvalidClientTokenId"})
        want_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
        assert caller["Arn"] == want_arn, (
            f"{user} ({dept}) holds a session whose ARN is not the {role_label} role's "
            f"{_SESSION} session (session name {caller['Arn'].rsplit('/', 1)[-1]!r})"
        )

        own_key = f"{dept}/roster.txt"
        body = _attempts(lambda k=own_key: session_s3.get_object(Bucket=bucket, Key=k),
                         {"AccessDenied", "InvalidAccessKeyId"})["Body"].read()
        assert body == contents[dept], f"{user} read {body!r} from its own department prefix"

        other = "ops" if dept == "eng" else "eng"
        other_key = f"{other}/roster.txt"
        refused = _read_error(session_s3, bucket, other_key)
        assert refused == (
            "AccessDenied",
            f"User: {want_arn} is not authorized to perform: s3:GetObject on resource: "
            f'"arn:aws:s3:::{bucket}/{other_key}" because no identity-based policy allows the '
            "s3:GetObject action",
        ), (
            f"{user} ({dept}) reading the {other} object answered code {refused[0]!r} "
            f"with a message of {len(refused[1])} characters ending {refused[1][-60:]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
