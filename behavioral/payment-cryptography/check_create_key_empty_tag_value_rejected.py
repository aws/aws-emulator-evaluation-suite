"""create-key-empty-tag-value-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-empty-tag-value-rejected"
GROUP = "tagging"
SERVICES = ["payment-cryptography"]


def _retire_key(pc, arn: str) -> None:
    """Schedule the key for deletion at the shortest window and read it back as pending."""
    try:
        pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code != "ConflictException":
            raise
    state = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
    if state != "DELETE_PENDING":
        raise AssertionError(f"key left in state {state!r} after DeleteKey, not DELETE_PENDING")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKey refuses a tag whose value is the empty string with a ValidationException naming
    the tag's position; the same request with a one-character value creates a key carrying it.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_Tag.html
    """
    # The SDK's own length check would stop an empty value before AWS sees it.
    pc = ctx.client("payment-cryptography", config=Config(parameter_validation=False))

    def _create(value: str) -> dict:
        return pc.create_key(
            KeyAttributes={
                "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
                "KeyClass": "SYMMETRIC_KEY",
                "KeyAlgorithm": "AES_128",
                "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
            },
            Exportable=False,
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-empty", "Value": value}],
        )["Key"]

    try:
        created = _create("")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda a=created["KeyArn"]: _retire_key(pc, a))
        raise AssertionError(
            f"CreateKey accepted an empty tag value and made a key in state {created['KeyState']!r}"
        )

    want = (
        "ValidationException",
        "1 validation error detected: Value '' at 'tags.2.member.value' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty tag value was refused with {got!r}, expected {want!r}"

    control = _create("x")
    ctx.on_cleanup(lambda a=control["KeyArn"]: _retire_key(pc, a))
    assert control["KeyState"] == "CREATE_COMPLETE", (
        f"the one-character tag value made a key in state {control['KeyState']!r}, expected "
        f"'CREATE_COMPLETE'"
    )
    listed = pc.list_tags_for_resource(ResourceArn=control["KeyArn"])["Tags"]
    held = {t["Key"]: t.get("Value") for t in listed}
    assert held.get("sim2real-empty") == "x", (
        f"the control key holds tag value {held.get('sim2real-empty')!r}, expected 'x'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
