"""create-activity-encryption-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-activity-encryption-type-outside-enum-rejected"
GROUP = "negative-classes"
SERVICES = ["stepfunctions"]

_UNLISTED_TYPE = "AWS_MANAGED_KEY"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _teardown(undo, *gone_codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateActivity refuses an encryptionConfiguration type outside AWS_OWNED_KEY and
    CUSTOMER_MANAGED_KMS_KEY and creates nothing; the same name with AWS_OWNED_KEY then succeeds.
    """
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-actenc-")
    arn = f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{name}"
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist"))
    labels = [{"key": "sim2real", "value": CHECK}]

    got = _refusal(
        lambda: sfn.create_activity(name=name, tags=labels, encryptionConfiguration={"type": _UNLISTED_TYPE})
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{_UNLISTED_TYPE}' at 'encryptionConfiguration.type' "
        "failed to satisfy constraint: Member must satisfy enum value set: "
        "[AWS_OWNED_KEY, CUSTOMER_MANAGED_KMS_KEY]",
    ), f"an unlisted encryption type was answered with {got!r}"

    missing = _refusal(lambda: sfn.describe_activity(activityArn=arn))
    assert missing == ("ActivityDoesNotExist", f"Activity Does Not Exist: '{arn}'"), (
        f"after the refused create, DescribeActivity answered {missing!r}"
    )

    created = sfn.create_activity(name=name, tags=labels, encryptionConfiguration={"type": "AWS_OWNED_KEY"})
    assert created["activityArn"] == arn, (
        f"the accepted create returned an ARN of a different shape: {created['activityArn'].split(':')[3:5]!r}"
    )
    described = sfn.describe_activity(activityArn=arn)
    assert described["name"] == name, f"DescribeActivity named the activity {described['name']!r}"
    assert described["encryptionConfiguration"] == {"type": "AWS_OWNED_KEY"}, (
        f"the stored encryption configuration is {described['encryptionConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
