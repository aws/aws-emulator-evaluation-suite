"""update-configuration-after-delete-completes-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-after-delete-completes-rejected"
GROUP = "configuration-lifecycle"
SERVICES = ["kafka"]

_ORIGINAL = b"message.max.bytes=1048588\n"
_REVISED = b"message.max.bytes=2097164\n"
_VERSIONS = ["3.9.x"]
_MISSING = ("BadRequestException", "Configuration ARN does not exist.")
_UPDATE_GONE = ("BadRequestException", "Configuration ARN does not exist.")
_REVISIONS_GONE = ("NotFoundException", "The requested resource doesn’t exist.")


def _failure(call):
    """(code, message) of the refusal; a call that goes through fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"a refusal was expected, the call answered {reply!r}")


def _cleanup(msk, arn):
    """Delete the configuration unless it already reads DELETING or does not resolve."""
    try:
        state = msk.describe_configuration(Arn=arn)["State"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err.get("Code") == "NotFoundException" or (err.get("Code"), err.get("Message")) == _MISSING:
            return
        raise
    if state != "DELETING":
        msk.delete_configuration(Arn=arn)


def _until_unresolvable(ctx, msk, arn):
    """DescribeConfiguration's refusal once the DELETING configuration is gone."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(600.0, left - 120.0))
    while True:
        try:
            state = msk.describe_configuration(Arn=arn)["State"]
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        if state != "DELETING":
            raise AssertionError(f"the deleted configuration reads {state!r}")
        if time.monotonic() > deadline:
            raise AssertionError("the configuration still reads DELETING at the deadline")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its delete has completed, a configuration updated to revision 2 refuses
    UpdateConfiguration with BadRequestException and ListConfigurationRevisions with
    NotFoundException.
    """
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-cfgdead")
    made = msk.create_configuration(Name=name, KafkaVersions=_VERSIONS, ServerProperties=_ORIGINAL)
    ctx.on_cleanup(lambda a=made["Arn"]: _cleanup(msk, a))
    arn = made["Arn"]

    updated = msk.update_configuration(Arn=arn, ServerProperties=_REVISED)
    assert updated["LatestRevision"]["Revision"] == 2, f"the live update answered {updated!r}"
    second = msk.describe_configuration_revision(Arn=arn, Revision=2)["ServerProperties"]
    assert second == _REVISED, f"revision 2 holds {second!r}"

    msk.delete_configuration(Arn=arn)
    gone = _until_unresolvable(ctx, msk, arn)
    assert gone == _MISSING, f"DescribeConfiguration on the deleted ARN gave {gone!r}"

    late_update = _failure(lambda: msk.update_configuration(Arn=arn, ServerProperties=_ORIGINAL))
    assert late_update == _UPDATE_GONE, f"UpdateConfiguration after the delete gave {late_update!r}"
    late_list = _failure(lambda: msk.list_configuration_revisions(Arn=arn))
    assert late_list == _REVISIONS_GONE, f"ListConfigurationRevisions after the delete gave {late_list!r}"
    still = _failure(lambda: msk.describe_configuration(Arn=arn))
    assert still == _MISSING, f"the refused update brought the configuration back: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
