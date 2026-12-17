"""vault-notifications-restore-job-events-replace-previous-set."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vault-notifications-restore-job-events-replace-previous-set"
GROUP = "notifications"
SERVICES = ["backup"]

_RESTORE_EVENTS = ["RESTORE_JOB_STARTED", "RESTORE_JOB_COMPLETED", "RESTORE_JOB_SUCCESSFUL",
                   "RESTORE_JOB_FAILED"]


def _ignore_missing(undo, *codes):
    """A teardown that treats only the resource's own not-found codes as already done."""
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return _run


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A vault accepts the four restore job events for its SNS topic and reads them back, and a later
    put with a different event list replaces the stored set rather than merging into it.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/backup-notifications.html
    """
    backup = ctx.client("backup")
    sns = ctx.client("sns")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-rjn-topic-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic_arn))
    assert re.fullmatch(rf"arn:[a-z-]+:sns:{re.escape(ctx.region)}:{ctx.account}:sim2real-rjn-topic-[0-9a-f]+",
                        topic_arn), f"topic ARN {topic_arn!r} is not this account's topic"

    vault = ctx.unique_name("sim2real-rjn-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_ignore_missing(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                                   "ResourceNotFoundException"))

    backup.put_backup_vault_notifications(
        BackupVaultName=vault, SNSTopicArn=topic_arn, BackupVaultEvents=_RESTORE_EVENTS
    )
    ctx.on_cleanup(_ignore_missing(
        lambda: backup.delete_backup_vault_notifications(BackupVaultName=vault),
        "ResourceNotFoundException"))

    got = backup.get_backup_vault_notifications(BackupVaultName=vault)
    assert got["BackupVaultName"] == vault, f"notifications read for vault {got['BackupVaultName']!r}"
    assert got["SNSTopicArn"] == topic_arn, f"stored topic {got['SNSTopicArn']!r}, expected {topic_arn!r}"
    assert sorted(got["BackupVaultEvents"]) == sorted(_RESTORE_EVENTS), (
        f"stored events {sorted(got['BackupVaultEvents'])!r}, expected {sorted(_RESTORE_EVENTS)!r}"
    )

    replacement = ["RESTORE_JOB_FAILED", "BACKUP_JOB_FAILED"]
    backup.put_backup_vault_notifications(
        BackupVaultName=vault, SNSTopicArn=topic_arn, BackupVaultEvents=replacement
    )
    again = backup.get_backup_vault_notifications(BackupVaultName=vault)
    assert sorted(again["BackupVaultEvents"]) == sorted(replacement), (
        f"after the second put the vault holds {sorted(again['BackupVaultEvents'])!r}, "
        f"expected exactly {sorted(replacement)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
