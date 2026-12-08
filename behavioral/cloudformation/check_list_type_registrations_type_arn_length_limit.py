"""list-type-registrations-type-arn-length-limit."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-type-registrations-type-arn-length-limit"
GROUP = "validation"
SERVICES = ["cloudformation"]

_ARN_MAX = 1024


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTypeRegistrations takes a TypeArn of at most 1024 characters: an ARN of exactly 1024
    characters for a never-registered type lists no tokens, and one of 1025 is refused by length.
    """
    cfn = ctx.client("cloudformation")
    stem = f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:type/resource/"
    type_name = ctx.unique_name("Sim2real-Arnlen-")

    short = cfn.list_type_registrations(TypeArn=stem + type_name)
    assert short["RegistrationTokenList"] == [], (
        f"a short ARN of a never-registered type listed {short['RegistrationTokenList']!r}"
    )

    at_limit = stem + type_name + "Z" * (_ARN_MAX - len(stem) - len(type_name))
    assert len(at_limit) == _ARN_MAX, f"the boundary ARN is {len(at_limit)} characters"
    accepted = cfn.list_type_registrations(TypeArn=at_limit)
    assert accepted["RegistrationTokenList"] == [], (
        f"a {_ARN_MAX}-character ARN listed {accepted['RegistrationTokenList']!r}"
    )

    over_limit = at_limit + "Z"
    try:
        answer = cfn.list_type_registrations(TypeArn=over_limit)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"a {_ARN_MAX + 1}-character ARN was accepted: {answer!r}")
    assert (code, message.replace(over_limit, "<arn>")) == (
        "ValidationError",
        "1 validation error detected: Value '<arn>' at 'typeArn' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_ARN_MAX}",
    ), f"a {_ARN_MAX + 1}-character ARN was refused with {(code, message[-160:])!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
