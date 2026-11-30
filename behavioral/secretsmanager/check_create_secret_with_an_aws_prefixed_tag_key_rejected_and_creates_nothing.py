"""create-secret-with-an-aws-prefixed-tag-key-rejected-and-creates-nothing."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-secret-with-an-aws-prefixed-tag-key-rejected-and-creates-nothing'
GROUP = 'validation'
SERVICES = ['secretsmanager']


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _purge(sm, name):
    """Force-delete secret ``name``; a secret that never existed is already gone."""

    def undo() -> None:
        try:
            sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSecret refuses a tag key in the reserved aws: namespace and creates no secret,
    while the same request with the key outside that namespace creates a tagged secret.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/managing-secrets_tagging.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-behav-awstagkey-")
    # Registered before the refused call so a wrongly accepted create is still removed.
    ctx.on_cleanup(_purge(sm, name))

    reserved = [{"Key": "sim2real", "Value": "awstagkey"}, {"Key": "aws:owner", "Value": "payments"}]
    got = _refusal(lambda: sm.create_secret(Name=name, SecretString="v1", Tags=reserved))
    assert got == ("InvalidParameterException", "You can't modify system tags. Tag key: 'aws:owner'."), (
        f"CreateSecret with the tag key 'aws:owner' answered {got!r}"
    )

    missing = _refusal(lambda: sm.describe_secret(SecretId=name))
    assert missing == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
        f"after the refused CreateSecret, DescribeSecret of its name answered {missing!r}"
    )

    allowed = [{"Key": "sim2real", "Value": "awstagkey"}, {"Key": "owner", "Value": "payments"}]
    created = sm.create_secret(Name=name, SecretString="v1", Tags=allowed)
    assert created["Name"] == name, f"CreateSecret answered the name {created['Name']!r}"

    held = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=created["ARN"]).get("Tags", [])}
    assert held == {"sim2real": "awstagkey", "owner": "payments"}, (
        f"the created secret carries the tags {held!r}"
    )
    value = sm.get_secret_value(SecretId=created["ARN"])["SecretString"]
    assert value == "v1", f"the created secret serves {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
