"""create-secret-naming-the-other-region-replica-of-its-key-is-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-naming-the-other-region-replica-of-its-key-is-rejected"
GROUP = "cross-service"
SERVICES = ["kms", "secretsmanager"]

_KEY_BUDGET_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where a refusal was expected")


def _secret_or_none(sm, secret_id):
    try:
        return sm.describe_secret(SecretId=secret_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_secret(ctx, sm, name) -> None:
    """Force-delete the secret and wait until DescribeSecret no longer finds it."""
    if _secret_or_none(sm, name) is None:
        return
    sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(1.0, min(60.0, left - 5.0)))
    while _secret_or_none(sm, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError("the secret was still described after its forced deletion")
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateSecret refuses a multi-Region key's replica ARN from another Region.

    No secret is left behind, and the same name created with the key's own-Region ARN succeeds.
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html
    """
    # The replica Region must differ from the run Region; us-east-1 is the default second Region.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    kms = ctx.client("kms")
    replica_kms = ctx.client("kms", region=replica_region)
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-xsvc-mrk")
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    key_arn = kms.create_key(
        Description=f"{name} primary", MultiRegion=True, Tags=tag
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    replica_arn = kms.replicate_key(
        KeyId=key_arn, ReplicaRegion=replica_region, Description=f"{name} replica", Tags=tag
    )["ReplicaKeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=replica_arn: replica_kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    deadline = time.monotonic() + _KEY_BUDGET_S
    while replica_kms.describe_key(KeyId=replica_arn)["KeyMetadata"]["KeyState"] != "Enabled":
        if time.monotonic() > deadline:
            raise AssertionError("the replica key never became Enabled")
        time.sleep(2)

    ctx.on_cleanup(lambda: _delete_secret(ctx, sm, name))
    code, message = _error(
        lambda: sm.create_secret(
            Name=name,
            SecretString="value",
            KmsKeyId=replica_arn,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert code == "InvalidParameterException", f"the other Region's replica answered {code!r}"
    # The relayed KMS refusal is graded around its request id, which differs per run.
    prefix = (
        f"The operation failed because of an invalid KMS key: Invalid arn {replica_region} "
        "(Service: AWSKMS; Status Code: 400; Error Code: NotFoundException; "
    )
    assert message.startswith(prefix) and message.endswith("; Proxy: null)"), (
        f"the refusal message was {message!r}"
    )
    assert _secret_or_none(sm, name) is None, "the refused CreateSecret left a secret behind"

    created = sm.create_secret(
        Name=name,
        SecretString="value",
        KmsKeyId=key_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    assert created["Name"] == name, f"CreateSecret with the own-Region ARN answered {created['Name']!r}"
    described = sm.describe_secret(SecretId=name)
    assert described["KmsKeyId"] == key_arn, "the secret does not report the own-Region key ARN"
    value = sm.get_secret_value(SecretId=name)["SecretString"]
    assert value == "value", f"the secret read back {value!r}"
    _delete_secret(ctx, sm, name)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
