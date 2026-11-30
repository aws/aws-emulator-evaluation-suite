"""custom-attribute-name-of-20-characters-reaches-the-id-token-and-21-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-attribute-name-of-20-characters-reaches-the-id-token-and-21-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]

_NAME_20 = "tierlevelforbilling1"
_NAME_21 = _NAME_20 + "x"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _id_claims(jwt: str) -> dict:
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _schema_names(idp, pool_id: str) -> set[str]:
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    return {a["Name"] for a in pool.get("SchemaAttributes", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A custom attribute whose name is 20 characters is added, stored on a user and issued as an
    ID token claim; a 21-character name is refused and never joins the pool schema.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    assert len(_NAME_20) == 20 and len(_NAME_21) == 21
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-canl-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    code, msg = _refusal(lambda: idp.add_custom_attributes(
        UserPoolId=pool_id,
        CustomAttributes=[{"Name": _NAME_21, "AttributeDataType": "String", "Mutable": True}],
    ))
    assert (code, msg) == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{_NAME_21}' at 'customAttributes.1.member.name' "
        "failed to satisfy constraint: Member must have length less than or equal to 20",
    ), f"a 21-character custom attribute name gave {(code, msg)!r}"
    assert f"custom:{_NAME_21}" not in _schema_names(idp, pool_id), (
        "the refused 21-character attribute joined the schema"
    )

    idp.add_custom_attributes(
        UserPoolId=pool_id,
        CustomAttributes=[{"Name": _NAME_20, "AttributeDataType": "String", "Mutable": True}],
    )
    names = _schema_names(idp, pool_id)
    assert f"custom:{_NAME_20}" in names, f"custom:{_NAME_20} missing from schema {sorted(names)!r}"
    assert f"custom:{_NAME_21}" not in names, "the refused 21-character attribute is in the schema"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-canl-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-canl-u-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": f"custom:{_NAME_20}", "Value": "gold"}],
    )
    password = "Cust0m-Attr!bute"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)

    # Writing the refused name on a user is refused too: the attribute does not exist.
    code, msg = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=user,
        UserAttributes=[{"Name": f"custom:{_NAME_21}", "Value": "gold"}],
    ))
    assert (code, msg) == (
        "InvalidParameterException",
        f"user.custom:{_NAME_21}: Attribute does not exist in the schema.\n",
    ), f"writing the undefined 21-character attribute gave {(code, msg)!r}"

    result = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    ).get("AuthenticationResult") or {}
    assert "IdToken" in result, f"sign-in returned no ID token: {result!r}"
    claims = _id_claims(result["IdToken"])
    assert claims.get(f"custom:{_NAME_20}") == "gold", (
        f"ID token custom:{_NAME_20} claim was {claims.get(f'custom:{_NAME_20}')!r}, expected 'gold'"
    )
    assert f"custom:{_NAME_21}" not in claims, "the ID token carries the refused attribute"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
