"""create-group-role-arn-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-role-arn-length-bounds-rejected"
GROUP = "group-role-validation"
SERVICES = ["cognito-idp"]

# Twenty characters, every segment the ARN grammar requires; the shortest RoleArn the API allows.
SHORTEST_ARN = "arn:aws:iam::1:role/"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but should have been refused: {got!r}")


def _gone_ok(undo, code: str):
    """A cleanup running ``undo``; only ``code`` means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _length_error(value: str, bound: str) -> str:
    return (
        f"1 validation error detected: Value '{value}' at 'roleArn' failed to satisfy constraint: "
        f"Member must have length {bound}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateGroup accepts a RoleArn of exactly 20 and 2048 characters and refuses 19 and 2049 with
    InvalidParameterException naming the bound; a refused group never exists, an accepted one keeps
    its RoleArn byte for byte."""
    # Client-side length checks would stop the 19-character request before it reaches the service.
    idp = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grparn-len-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))

    prefix = f"arn:aws:iam::{ctx.account}:role/"
    longest = prefix + "r" * (2048 - len(prefix))
    too_long = longest + "r"
    too_short = SHORTEST_ARN[:-1]
    assert (len(SHORTEST_ARN), len(too_short), len(longest), len(too_long)) == (20, 19, 2048, 2049)

    accepted = {}
    for label, arn in (("min", SHORTEST_ARN), ("max", longest)):
        name = f"bound-{label}"
        made = idp.create_group(UserPoolId=pool_id, GroupName=name, RoleArn=arn)["Group"]
        ctx.on_cleanup(_gone_ok(lambda n=name: idp.delete_group(UserPoolId=pool_id, GroupName=n),
                                "ResourceNotFoundException"))
        assert made["RoleArn"] == arn, (
            f"CreateGroup echoed a {len(made.get('RoleArn') or '')}-character RoleArn for {name!r}, "
            f"expected the {len(arn)}-character one sent"
        )
        accepted[name] = arn

    for name, arn, bound in (
        ("over-max", too_long, "less than or equal to 2048"),
        ("under-min", too_short, "greater than or equal to 20"),
    ):
        got = _refusal(lambda n=name, a=arn: idp.create_group(
            UserPoolId=pool_id, GroupName=n, RoleArn=a))
        want = ("InvalidParameterException", _length_error(arn, bound))
        assert got == want, f"a {len(arn)}-character RoleArn was refused with {got!r}, expected {want!r}"
        missing = _refusal(lambda n=name: idp.get_group(UserPoolId=pool_id, GroupName=n))
        assert missing == ("ResourceNotFoundException", "Group not found."), (
            f"GetGroup for the refused group {name!r} answered {missing!r}, expected not found"
        )

    for name, arn in accepted.items():
        read = idp.get_group(UserPoolId=pool_id, GroupName=name)["Group"]
        assert read["RoleArn"] == arn, (
            f"GetGroup returned a {len(read.get('RoleArn') or '')}-character RoleArn for {name!r}, "
            f"expected the {len(arn)}-character one stored"
        )

    listed = {}
    for page in idp.get_paginator("list_groups").paginate(UserPoolId=pool_id):
        listed.update({g["GroupName"]: g.get("RoleArn") for g in page["Groups"]})
    assert listed == accepted, (
        f"ListGroups holds {sorted(listed)!r}, expected exactly the accepted {sorted(accepted)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
