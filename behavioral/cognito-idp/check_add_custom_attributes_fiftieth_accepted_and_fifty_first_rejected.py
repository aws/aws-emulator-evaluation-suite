"""add-custom-attributes-fiftieth-accepted-and-fifty-first-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-custom-attributes-fiftieth-accepted-and-fifty-first-rejected"
GROUP = "custom-attribute-limits"
SERVICES = ["cognito-idp"]

_POOL_LIMIT = 50
_OVER_LIMIT = (
    "InvalidParameterException",
    f"Cannot have more than {_POOL_LIMIT} custom attributes defined in schema",
)


def _attr(index: int) -> dict:
    return {"Name": f"slot{index:02d}", "AttributeDataType": "String", "Mutable": True}


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected, the call was accepted: {answer!r}")


def _drop_pool(idp, pool_id: str):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _custom_names(idp, pool_id: str) -> list[str]:
    schema = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["SchemaAttributes"]
    return sorted(a["Name"] for a in schema if a["Name"].startswith("custom:"))


def _settled_names(idp, pool_id: str, want: list[str]) -> list[str]:
    """The pool's custom attribute names, re-read a bounded number of times until they equal ``want``."""
    held = _custom_names(idp, pool_id)
    for _ in range(9):
        if held == want:
            break
        time.sleep(2)
        held = _custom_names(idp, pool_id)
    return held


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A user pool holds at most 50 custom attributes: the 50th is added, a 51st is refused, and a
    request that would cross the limit is refused whole, adding none of its attributes.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cattr50-"),
        Schema=[_attr(i) for i in range(1, 26)],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[_attr(i) for i in range(26, 50)])
    expected_49 = [f"custom:slot{i:02d}" for i in range(1, 50)]
    held = _settled_names(idp, pool_id, expected_49)
    assert held == expected_49, f"after adding 24 to 25 the pool holds {len(held)}: {held!r}"

    crossing = _refusal(
        lambda: idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[_attr(50), _attr(51)])
    )
    assert crossing == _OVER_LIMIT, f"adding two to 49 answered {crossing!r}"
    held = _custom_names(idp, pool_id)
    assert held == expected_49, f"the refused two-attribute request left {len(held)}: {held!r}"

    idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[_attr(_POOL_LIMIT)])
    expected_50 = [f"custom:slot{i:02d}" for i in range(1, _POOL_LIMIT + 1)]
    held = _settled_names(idp, pool_id, expected_50)
    assert held == expected_50, f"after the 50th the pool holds {len(held)}: {held!r}"

    over = _refusal(lambda: idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[_attr(51)]))
    assert over == _OVER_LIMIT, f"adding a 51st answered {over!r}"
    held = _custom_names(idp, pool_id)
    assert held == expected_50, f"the refused 51st left the pool holding {len(held)}: {held!r}"
    assert "custom:slot51" not in held, "the refused 51st attribute is in the schema"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
