"""vault-notifications-put-replaces-topic-and-events."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vault-notifications-put-replaces-topic-and-events"
GROUP = "notifications"
SERVICES = ["backup"]

_FIRST_EVENTS = ["BACKUP_JOB_STARTED", "RESTORE_JOB_COMPLETED", "RECOVERY_POINT_MODIFIED"]
_SECOND_EVENTS = ["COPY_JOB_FAILED"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {result!r}")


def _topic(ctx, sns, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), "CreateTopic returned an ARN that does not name the topic it created"
    return arn


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Each PutBackupVaultNotifications turns on exactly its own topic and events, replacing the
    vault's previous subscription instead of merging, and a malformed topic ARN changes nothing.
    """
    backup = ctx.client("backup")
    sns = ctx.client("sns")

    vault = ctx.unique_name("sim2real-ntfy-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                             "ResourceNotFoundException"))
    first_topic = _topic(ctx, sns, "sim2real-ntfy-a-")
    second_topic = _topic(ctx, sns, "sim2real-ntfy-b-")
    assert first_topic != second_topic, "two topics with different names share one ARN"

    code, message = _refusal(lambda: backup.get_backup_vault_notifications(BackupVaultName=vault))
    assert (code, message) == (
        "ResourceNotFoundException", "Failed reading notifications from database for Backup vault"
    ), f"a vault with no subscription answered {code!r}: {message!r}"

    backup.put_backup_vault_notifications(
        BackupVaultName=vault, SNSTopicArn=first_topic, BackupVaultEvents=_FIRST_EVENTS
    )
    ctx.on_cleanup(_teardown(
        lambda: backup.delete_backup_vault_notifications(BackupVaultName=vault),
        "ResourceNotFoundException"))
    on = backup.get_backup_vault_notifications(BackupVaultName=vault)
    assert on["SNSTopicArn"] == first_topic, "the first subscription names another topic"
    assert sorted(on["BackupVaultEvents"]) == sorted(_FIRST_EVENTS), (
        f"the first subscription reads back events {on['BackupVaultEvents']!r}"
    )

    backup.put_backup_vault_notifications(
        BackupVaultName=vault, SNSTopicArn=second_topic, BackupVaultEvents=_SECOND_EVENTS
    )
    replaced = backup.get_backup_vault_notifications(BackupVaultName=vault)
    assert replaced["SNSTopicArn"] == second_topic, (
        "after the second put the subscription still names the first topic"
    )
    assert replaced["BackupVaultEvents"] == _SECOND_EVENTS, (
        f"the second put should leave only its own events, read {replaced['BackupVaultEvents']!r}"
    )

    code, message = _refusal(lambda: backup.put_backup_vault_notifications(
        BackupVaultName=vault, SNSTopicArn="not-an-arn", BackupVaultEvents=_FIRST_EVENTS
    ))
    assert (code, message) == ("InvalidParameterValueException", "Provided SNS topic ARN is invalid"), (
        f"a malformed topic ARN was refused with {code!r}: {message!r}"
    )
    kept = backup.get_backup_vault_notifications(BackupVaultName=vault)
    assert (kept["SNSTopicArn"], kept["BackupVaultEvents"]) == (second_topic, _SECOND_EVENTS), (
        f"the refused put changed the subscription; events now {kept['BackupVaultEvents']!r}"
    )

    backup.delete_backup_vault_notifications(BackupVaultName=vault)
    code, message = _refusal(lambda: backup.get_backup_vault_notifications(BackupVaultName=vault))
    assert (code, message) == (
        "ResourceNotFoundException", "Failed reading notifications from database for Backup vault"
    ), f"after the delete the subscription read answered {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
