"""security-configurations-list-item-agrees-with-single-read."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configurations-list-item-agrees-with-single-read"
GROUP = "security-configuration"
SERVICES = ["glue"]

_FIELDS = ("Name", "CreatedTimeStamp", "EncryptionConfiguration")
_CLOCK_SLACK = timedelta(minutes=5)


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


def _encryption(s3_mode: str) -> dict:
    return {
        "S3Encryption": [{"S3EncryptionMode": s3_mode}],
        "CloudWatchEncryption": {"CloudWatchEncryptionMode": "DISABLED"},
        "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "DISABLED"},
    }


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each security configuration GetSecurityConfigurations lists carries the same Name,
    CreatedTimeStamp and EncryptionConfiguration that GetSecurityConfiguration returns for it.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetSecurityConfigurations.html
    """
    glue = ctx.client("glue")
    modes = {}
    created_after = datetime.now(timezone.utc) - _CLOCK_SLACK
    for mode in ("SSE-S3", "DISABLED"):
        name = ctx.unique_name("sim2real-secconf-")
        glue.create_security_configuration(Name=name, EncryptionConfiguration=_encryption(mode))
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_security_configuration(Name=n),
                                 "EntityNotFoundException"))
        modes[name] = mode
    created_before = datetime.now(timezone.utc) + _CLOCK_SLACK

    listed = {}
    for page in glue.get_paginator("get_security_configurations").paginate(
        PaginationConfig={"PageSize": 25}
    ):
        for item in page["SecurityConfigurations"]:
            if item["Name"] in modes:
                assert item["Name"] not in listed, f"{item['Name']!r} was listed twice"
                listed[item["Name"]] = item
    assert sorted(listed) == sorted(modes), f"GetSecurityConfigurations listed {sorted(listed)!r} of ours"

    for name, mode in modes.items():
        single = glue.get_security_configuration(Name=name)["SecurityConfiguration"]
        item = listed[name]
        stamp = single["CreatedTimeStamp"]
        assert isinstance(stamp, datetime), f"CreatedTimeStamp read back as {type(stamp).__name__}"
        assert created_after <= stamp <= created_before, (
            f"CreatedTimeStamp {stamp.isoformat()} lies outside the create window "
            f"{created_after.isoformat()} .. {created_before.isoformat()}"
        )
        for field in _FIELDS:
            assert item[field] == single[field], (
                f"{field} differs for one configuration: list {item[field]!r}, get {single[field]!r}"
            )
        s3_modes = [e["S3EncryptionMode"] for e in single["EncryptionConfiguration"]["S3Encryption"]]
        assert s3_modes == [mode], f"S3 encryption read back as {s3_modes!r}, created as {mode!r}"
        cw = single["EncryptionConfiguration"]["CloudWatchEncryption"]["CloudWatchEncryptionMode"]
        assert cw == "DISABLED", f"CloudWatch encryption read back as {cw!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
