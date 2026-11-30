"""create-secret-non-partner-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-non-partner-type-rejected"
GROUP = "secret-type"
SERVICES = ["secretsmanager"]

_TYPE_MAX = 256


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _forget(sm, secret_id: str):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateSecret treats an empty Type as an ordinary secret, refuses a 256-character Type naming
    no partner as invalid, and refuses a 257-character Type on length; neither refusal creates it.
    """
    sm = ctx.client("secretsmanager")
    owner_tag = [{"Key": "sim2real", "Value": CHECK}]

    plain = ctx.unique_name("sim2real-type-empty-")
    made = sm.create_secret(Name=plain, SecretString="ordinary", Tags=owner_tag, Type="")
    ctx.on_cleanup(_forget(sm, made["ARN"]))
    described = sm.describe_secret(SecretId=made["ARN"])
    assert "Type" not in described, (
        f"an empty Type should leave the secret untyped; DescribeSecret reports {described.get('Type')!r}"
    )
    value = sm.get_secret_value(SecretId=made["ARN"])["SecretString"]
    assert value == "ordinary", f"the secret created with an empty Type reads back {value!r}"

    at_max = ctx.unique_name("sim2real-type-max-")
    ctx.on_cleanup(_forget(sm, at_max))
    got = _refusal(lambda: sm.create_secret(
        Name=at_max, SecretString="typed", Tags=owner_tag, Type="p" * _TYPE_MAX
    ))
    assert got == ("InvalidParameterException", "Invalid type."), (
        f"a {_TYPE_MAX}-character Type naming no partner gave {got!r}"
    )

    over = ctx.unique_name("sim2real-type-over-")
    ctx.on_cleanup(_forget(sm, over))
    too_long = "p" * (_TYPE_MAX + 1)
    got = _refusal(lambda: sm.create_secret(
        Name=over, SecretString="typed", Tags=owner_tag, Type=too_long
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long[:64]} ...' at 'type' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TYPE_MAX}",
    )
    assert got == want, f"a {_TYPE_MAX + 1}-character Type gave {got!r}, expected {want!r}"

    for name in (at_max, over):
        missing = _refusal(lambda n=name: sm.describe_secret(SecretId=n))
        assert missing == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
            f"a refused CreateSecret left a secret behind: DescribeSecret gave {missing!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
