"""put-parameter-key-id-outside-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-key-id-outside-pattern-rejected"
GROUP = "secure-string"
SERVICES = ["kms", "ssm"]


def _failure(call):
    """Code and message of the refusal ``call`` raises; a call that succeeds fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write was accepted when it should have been refused: {result!r}")


def _clear(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _key_alias(ctx) -> str:
    """An alias of a key the check creates; the key is scheduled for deletion after every use."""
    kms = ctx.client("kms")
    key_id = kms.create_key(
        Description="sim2real parameter key-id pattern",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    alias = "alias/" + ctx.unique_name("sim2real-keypattern-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)

    def drop_alias() -> None:
        try:
            kms.delete_alias(AliasName=alias)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(drop_alias)
    return alias


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SecureString write whose KeyId holds a character outside [a-zA-Z0-9:/_-] is refused as
    a validation error and stores nothing; the key alias it differs from encrypts normally.
    """
    ssm = ctx.client("ssm")
    folder = "/" + ctx.unique_name("sim2real-keypattern-")
    good = f"{folder}/accepted"
    bad = f"{folder}/refused"
    secret = "pattern-guarded-value"
    alias = _key_alias(ctx)

    ssm.put_parameter(Name=good, Value=secret, Type="SecureString", KeyId=alias,
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _clear(ssm, good))
    stored = ssm.get_parameter(Name=good, WithDecryption=True)["Parameter"]
    assert (stored["Type"], stored["Value"]) == ("SecureString", secret), (
        f"the alias write read back as type {stored['Type']!r}"
    )

    ctx.on_cleanup(lambda: _clear(ssm, bad))
    off_pattern = alias + "."
    code, message = _failure(lambda: ssm.put_parameter(
        Name=bad, Value=secret, Type="SecureString", KeyId=off_pattern,
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{off_pattern}' at 'keyId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ^([a-zA-Z0-9:/_-]+)$",
    ), f"KeyId {off_pattern!r} gave {code!r}: {message!r}"

    code, message = _failure(lambda: ssm.get_parameter(Name=bad))
    assert (code, message) == ("ParameterNotFound", ""), (
        f"reading the refused parameter gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
