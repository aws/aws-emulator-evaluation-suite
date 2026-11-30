"""list-users-attributes-to-get-control-character-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-users-attributes-to-get-control-character-rejected"
GROUP = "attribute-projection"
SERVICES = ["cognito-idp"]

# U+0007 is a control character, outside the letter/mark/symbol/number/punctuation/space classes.
BAD_NAME = "given\u0007name"


def _code_and_message(fn) -> tuple[str, str]:
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected, the call returned {res!r}")


def _delete_quietly_if_gone(op, *gone: str):
    def fire() -> None:
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return fire


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListUsers projects each user onto the AttributesToGet names, and refuses a name holding a
    control character with InvalidParameterException instead of returning any user.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attrget-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                           "ResourceNotFoundException"))

    login = ctx.unique_name("sim2real-attrget-u-")
    idp.admin_create_user(
        UserPoolId=pool, Username=login, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Martha"},
                        {"Name": "family_name", "Value": "Rivera"}],
    )
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda p=pool, u=login: idp.admin_delete_user(UserPoolId=p, Username=u),
        "UserNotFoundException", "ResourceNotFoundException"))

    narrowed = idp.list_users(
        UserPoolId=pool, AttributesToGet=["given_name"], Filter=f'username = "{login}"',
    )["Users"]
    assert [u["Username"] for u in narrowed] == [login], (
        f"the username filter returned {len(narrowed)} user(s), expected exactly the one created"
    )
    attrs = {a["Name"]: a["Value"] for a in narrowed[0]["Attributes"]}
    assert attrs == {"given_name": "Martha"}, (
        f"AttributesToGet=['given_name'] projected the user to {attrs!r}"
    )

    full = idp.list_users(UserPoolId=pool, Filter=f'username = "{login}"')["Users"]
    every = {a["Name"]: a["Value"] for a in full[0]["Attributes"]}
    assert every.get("family_name") == "Rivera" and every.get("given_name") == "Martha", (
        f"without AttributesToGet the user carried {sorted(every)!r}"
    )

    got = _code_and_message(lambda: idp.list_users(
        UserPoolId=pool, AttributesToGet=[BAD_NAME], Filter=f'username = "{login}"'))
    assert got == ("InvalidParameterException",
                   f"1 validation error detected: Value '[{BAD_NAME}]' at 'attributesToGet' failed "
                   "to satisfy constraint: Member must satisfy constraint: [Member must have length "
                   "less than or equal to 32, Member must have length greater than or equal to 1, "
                   "Member must satisfy regular expression pattern: [\\p{L}\\p{M}\\p{S}\\p{N}\\p{P}]+]"), (
        f"an attribute name with a control character was answered with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
