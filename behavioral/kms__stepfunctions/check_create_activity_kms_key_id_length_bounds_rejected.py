"""create-activity-kms-key-id-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-activity-kms-key-id-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["kms", "stepfunctions"]

_KEY_ID_MAX = 2048
_CMK = "CUSTOMER_MANAGED_KMS_KEY"


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {answer!r}")


def _retire_key(kms, key_id):
    """Disable the key and schedule it for deletion after the minimum 7 days."""
    kms.disable_key(KeyId=key_id)
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _activity_names(sfn):
    pages = sfn.get_paginator("list_activities").paginate()
    return {a["name"] for page in pages for a in page["activities"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateActivity refuses an encryption kmsKeyId that is empty or over 2048 characters,
    creates no activity for either, and accepts a customer managed key ARN.
    """
    kms = ctx.client("kms")
    sfn = ctx.client("stepfunctions")
    # The SDK checks the minimum length itself; the empty key id must reach the service.
    raw = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    key_arn = kms.create_key(
        Description="sim2real activity encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_arn))

    control = ctx.unique_name("sim2real-xsvc-act-")
    created = sfn.create_activity(
        name=control,
        encryptionConfiguration={"type": _CMK, "kmsKeyId": key_arn},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(
        _gone_ok(lambda: sfn.delete_activity(activityArn=created), "ActivityDoesNotExist")
    )
    enc = sfn.describe_activity(activityArn=created)["encryptionConfiguration"]
    assert (enc["type"], enc["kmsKeyId"]) == (_CMK, key_arn), (
        f"the control activity reads back encryption {enc!r}, expected its customer managed key"
    )

    names = {
        "empty": ctx.unique_name("sim2real-xsvc-act-"),
        "over": ctx.unique_name("sim2real-xsvc-act-"),
    }
    key_ids = {
        "empty": "",
        "over": "alias/" + "k" * (_KEY_ID_MAX + 1 - len("alias/")),
    }
    arn_head = created.rsplit(":", 1)[0]
    got = {}
    for case, name in names.items():
        # Deletes the activity should a refused create succeed after all.
        ctx.on_cleanup(
            _gone_ok(
                lambda a=f"{arn_head}:{name}": sfn.delete_activity(activityArn=a),
                "ActivityDoesNotExist",
            )
        )
        got[case] = _refusal(
            lambda n=name, k=key_ids[case]: raw.create_activity(
                name=n,
                encryptionConfiguration={"type": _CMK, "kmsKeyId": k},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        )
    member = "encryptionConfiguration.kmsKeyId"
    want = {
        "empty": (
            "ValidationException",
            f"1 validation error detected: Value '' at '{member}' failed to satisfy constraint: "
            "Member must have length greater than or equal to 1",
        ),
        "over": (
            "ValidationException",
            f"1 validation error detected: Value '{key_ids['over']}' at '{member}' failed to "
            f"satisfy constraint: Member must have length less than or equal to {_KEY_ID_MAX}",
        ),
    }
    for case in want:
        assert got[case] == want[case], (
            f"CreateActivity with a {len(key_ids[case])}-character kmsKeyId was refused with "
            f"{got[case][0]!r}: {got[case][1]!r}, expected {want[case][0]!r}"
        )

    listed = _activity_names(sfn)
    leaked = sorted(n for n in names.values() if n in listed)
    assert control in listed and not leaked, (
        f"control listed: {control in listed!r}; refused activities that exist anyway: {len(leaked)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
