"""create-secret-tag-key-of-129-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-tag-key-of-129-characters-rejected"
GROUP = "tag-key-length"
SERVICES = ["secretsmanager"]

_KEY_LIMIT = 128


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
    """CreateSecret stores a tag whose key is exactly 128 characters and refuses a 129-character key
    in the same tag list without creating the secret at all.
    """
    sm = ctx.client("secretsmanager")
    owner_tag = {"Key": "sim2real", "Value": CHECK}

    longest_key = "q" * _KEY_LIMIT
    kept = ctx.unique_name("sim2real-tagkey-ok-")
    made = sm.create_secret(
        Name=kept, SecretString="at-the-limit",
        Tags=[owner_tag, {"Key": longest_key, "Value": "edge"}],
    )
    ctx.on_cleanup(_forget(sm, made["ARN"]))
    stored = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=made["ARN"])["Tags"]}
    assert stored.get(longest_key) == "edge", (
        f"a {_KEY_LIMIT}-character tag key was not stored with its value; keys of length "
        f"{sorted(len(k) for k in stored)!r}"
    )

    too_long = "q" * (_KEY_LIMIT + 1)
    refused_name = ctx.unique_name("sim2real-tagkey-over-")
    ctx.on_cleanup(_forget(sm, refused_name))
    got = _refusal(lambda: sm.create_secret(
        Name=refused_name, SecretString="past-the-limit",
        Tags=[owner_tag, {"Key": too_long, "Value": "edge"}],
    ))
    # The message quotes the first 64 characters of the value and the 1-based list position.
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long[:64]} ...' at 'tags.2.member.key' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_KEY_LIMIT}",
    )
    assert got == want, f"a {_KEY_LIMIT + 1}-character tag key gave {got!r}, expected {want!r}"

    missing = _refusal(lambda: sm.describe_secret(SecretId=refused_name))
    assert missing == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
        f"the refused CreateSecret left something behind: DescribeSecret gave {missing!r}"
    )

    value = sm.get_secret_value(SecretId=made["ARN"])["SecretString"]
    assert value == "at-the-limit", f"the accepted secret reads back {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
