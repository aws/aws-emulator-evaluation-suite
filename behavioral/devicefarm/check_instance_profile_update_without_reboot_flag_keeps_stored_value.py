"""instance-profile-update-without-reboot-flag-keeps-stored-value."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-profile-update-without-reboot-flag-keeps-stored-value"
GROUP = "instance-profile"
SERVICES = ["devicefarm"]

_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _profile_arn_pattern(ctx) -> str:
    """An instance profile ARN in this account and Region, partition included."""
    return rf"arn:aws[a-z-]*:devicefarm:{re.escape(ctx.region)}:{ctx.account}:instanceprofile:{_ID}"


def _stored(df, arn: str) -> dict:
    return df.get_instance_profile(arn=arn)["instanceProfile"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """rebootAfterUse defaults to true on a new instance profile; an UpdateInstanceProfile that
    omits it leaves the stored value as it was, whether true or false, while applying the rest.
    """
    df = ctx.client("devicefarm")
    arn_pattern = _profile_arn_pattern(ctx)

    default_name = ctx.unique_name("sim2real-df-ipdef-")
    default_arn = df.create_instance_profile(name=default_name)["instanceProfile"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=default_arn: df.delete_instance_profile(arn=a),
                             "NotFoundException"))
    assert re.fullmatch(arn_pattern, default_arn), (
        f"CreateInstanceProfile returned an ARN of an unexpected form ({len(default_arn)} chars)"
    )

    off_name = ctx.unique_name("sim2real-df-ipoff-")
    off_arn = df.create_instance_profile(name=off_name, rebootAfterUse=False)["instanceProfile"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=off_arn: df.delete_instance_profile(arn=a),
                             "NotFoundException"))
    assert re.fullmatch(arn_pattern, off_arn), (
        f"CreateInstanceProfile returned an ARN of an unexpected form ({len(off_arn)} chars)"
    )
    assert off_arn != default_arn, "two CreateInstanceProfile calls returned the same ARN"

    before_default = _stored(df, default_arn)
    assert before_default["rebootAfterUse"] is True, (
        f"a profile created without rebootAfterUse read back {before_default.get('rebootAfterUse')!r}, "
        "expected the documented default True"
    )
    before_off = _stored(df, off_arn)
    assert before_off["rebootAfterUse"] is False, (
        f"a profile created with rebootAfterUse=False read back {before_off.get('rebootAfterUse')!r}"
    )

    note = "updated without the reboot flag"
    df.update_instance_profile(arn=off_arn, description=note)
    df.update_instance_profile(arn=default_arn, description=note, packageCleanup=True)

    after_off = _stored(df, off_arn)
    assert after_off.get("description") == note, (
        f"the description update was not stored: read back {after_off.get('description')!r}"
    )
    assert after_off["rebootAfterUse"] is False, (
        f"an update omitting rebootAfterUse changed the stored False to {after_off['rebootAfterUse']!r}"
    )

    after_default = _stored(df, default_arn)
    assert (after_default.get("description"), after_default["packageCleanup"],
            after_default["rebootAfterUse"]) == (note, True, True), (
        "after an update of description and packageCleanup the profile read back "
        f"description={after_default.get('description')!r}, "
        f"packageCleanup={after_default['packageCleanup']!r}, "
        f"rebootAfterUse={after_default['rebootAfterUse']!r}; expected {note!r}, True, True"
    )

    df.update_instance_profile(arn=off_arn, rebootAfterUse=True)
    flipped = _stored(df, off_arn)
    assert (flipped["rebootAfterUse"], flipped.get("description")) == (True, note), (
        f"setting rebootAfterUse=True read back rebootAfterUse={flipped['rebootAfterUse']!r}, "
        f"description={flipped.get('description')!r}; expected True and the earlier description"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
