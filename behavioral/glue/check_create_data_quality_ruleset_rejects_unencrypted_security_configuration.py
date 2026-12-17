"""create-data-quality-ruleset-rejects-unencrypted-security-configuration."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-quality-ruleset-rejects-unencrypted-security-configuration"
GROUP = "data-quality"
SERVICES = ["glue"]

_RULES = 'Rules = [ ColumnCount = 3, IsUnique "invoice_no" ]'


def _guard(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answered = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _account_masked(message: str) -> str:
    """The message with any 12-digit account id shown as ``<account>``, so no identity is graded."""
    return re.sub(r"\b\d{12}\b", "<account>", message)


def _security_configuration(glue, name: str, dq_encryption: dict) -> None:
    glue.create_security_configuration(
        Name=name,
        EncryptionConfiguration={
            "S3Encryption": [{"S3EncryptionMode": "DISABLED"}],
            "CloudWatchEncryption": {"CloudWatchEncryptionMode": "DISABLED"},
            "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "DISABLED"},
            "DataQualityEncryption": dq_encryption,
        },
    )


def _delete_ruleset(glue, name: str) -> None:
    """Delete the ruleset and read until it is gone, so its key outlives it."""
    glue.delete_data_quality_ruleset(Name=name)
    for _ in range(30):
        try:
            glue.get_data_quality_ruleset(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"ruleset {name!r} still readable 60 s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataQualityRuleset refuses a security configuration whose data quality encryption is
    DISABLED and stores nothing, while the same ruleset under an SSE-KMS configuration is created.
    """
    glue = ctx.client("glue")
    kms = ctx.client("kms")

    key_id = kms.create_key(
        Description="sim2real ruleset encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    # last cleanup step: every ruleset using the key is deleted before the key is scheduled away
    ctx.on_cleanup(_guard(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"
    ))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    plain = ctx.unique_name("sim2real-dqenc-plain-")
    _security_configuration(glue, plain, {"DataQualityEncryptionMode": "DISABLED"})
    ctx.on_cleanup(_guard(
        lambda: glue.delete_security_configuration(Name=plain), "EntityNotFoundException"
    ))
    sealed = ctx.unique_name("sim2real-dqenc-kms-")
    _security_configuration(glue, sealed, {"DataQualityEncryptionMode": "SSE-KMS",
                                           "KmsKeyArn": key_arn})
    ctx.on_cleanup(_guard(
        lambda: glue.delete_security_configuration(Name=sealed), "EntityNotFoundException"
    ))

    ruleset = ctx.unique_name("sim2real-dqenc-rules-")
    code, message = _refusal(lambda: glue.create_data_quality_ruleset(
        Name=ruleset, Ruleset=_RULES, DataQualitySecurityConfiguration=plain,
        Tags={"sim2real": CHECK},
    ))
    # registered before the assert: an accepting target would otherwise leak the ruleset
    ctx.on_cleanup(_guard(lambda: _delete_ruleset(glue, ruleset), "EntityNotFoundException"))
    assert (code, message) == (
        "InvalidInputException",
        f"Security configuration with name {plain} has encryption mode disabled",
    ), f"a ruleset under a DISABLED configuration answered {code!r}: {message!r}"

    code, message = _refusal(lambda: glue.get_data_quality_ruleset(Name=ruleset))
    assert (code, _account_masked(message)) == (
        "EntityNotFoundException",
        f"Cannot find Data Quality Ruleset in account <account> with name {ruleset}",
    ), f"the refused ruleset read back as {code!r}: {message!r}"

    glue.create_data_quality_ruleset(
        Name=ruleset, Ruleset=_RULES, DataQualitySecurityConfiguration=sealed,
        Tags={"sim2real": CHECK},
    )
    stored = glue.get_data_quality_ruleset(Name=ruleset)
    assert stored["DataQualitySecurityConfiguration"] == sealed, (
        f"the accepted ruleset names configuration {stored.get('DataQualitySecurityConfiguration')!r}"
    )
    assert stored["Ruleset"] == _RULES, f"the accepted ruleset text is {stored.get('Ruleset')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
