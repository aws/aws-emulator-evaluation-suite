"""vault-notifications-index-events-kept-unlisted-event-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vault-notifications-index-events-kept-unlisted-event-rejected"
GROUP = "notifications"
SERVICES = ["backup"]

_INDEX_EVENTS = [
    "RECOVERY_POINT_INDEX_COMPLETED",
    "RECOVERY_POINT_INDEX_DELETED",
    "RECOVERY_POINT_INDEXING_FAILED",
]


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


def _topic(ctx, sns, prefix: str) -> str:
    """Create a tagged topic, register its delete and return its ARN, checked against its name."""
    name = ctx.unique_name(prefix)
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), "CreateTopic returned an ARN that does not name the topic it created"
    return arn


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A vault subscribes its topic to the three recovery point indexing events, while a request that
    adds one event outside the selectable list is refused whole and leaves the subscription as it was.
    """
    backup = ctx.client("backup")
    sns = ctx.client("sns")

    vault = ctx.unique_name("sim2real-idxn-vault-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=vault),
                             "ResourceNotFoundException"))

    topic_arn = _topic(ctx, sns, "sim2real-idxn-topic-")
    other_topic = _topic(ctx, sns, "sim2real-idxn-other-")
    assert other_topic != topic_arn, "two topics with different names share one ARN"

    backup.put_backup_vault_notifications(
        BackupVaultName=vault, SNSTopicArn=topic_arn, BackupVaultEvents=_INDEX_EVENTS
    )
    ctx.on_cleanup(_teardown(
        lambda: backup.delete_backup_vault_notifications(BackupVaultName=vault),
        "ResourceNotFoundException"))

    first = backup.get_backup_vault_notifications(BackupVaultName=vault)
    assert first["BackupVaultName"] == vault, f"read back vault name {first['BackupVaultName']!r}"
    assert first["SNSTopicArn"] == topic_arn, "the subscription names a different topic"
    assert sorted(first["BackupVaultEvents"]) == sorted(_INDEX_EVENTS), (
        f"subscribed events read back as {first['BackupVaultEvents']!r}"
    )

    # Another topic with one selectable event beside one that is not: the whole request is refused.
    code, message = _refusal(lambda: backup.put_backup_vault_notifications(
        BackupVaultName=vault, SNSTopicArn=other_topic,
        BackupVaultEvents=["BACKUP_JOB_STARTED", "RECOVERY_POINT_INDEX_STARTED"],
    ))
    assert code == "InvalidParameterValueException", f"an unlisted event was refused with {code!r}"
    # A fixed sentence, then every selectable event name joined by ", "; the set of names varies as
    # the service adds events, so only the names are taken from the message.
    names = re.findall(r"[A-Z][A-Z0-9_]*", message.removeprefix("Please select "))
    expected = f"Please select from the following list of notifications {', '.join(names)}"
    assert message == expected, f"refusal message was {message!r}"
    listed = set(names)
    assert set(_INDEX_EVENTS) <= listed, f"the refusal does not list every index event: {message!r}"
    assert "RECOVERY_POINT_INDEX_STARTED" not in listed, (
        f"the refusal lists the unlisted event as selectable: {message!r}"
    )

    after = backup.get_backup_vault_notifications(BackupVaultName=vault)
    assert after["SNSTopicArn"] == topic_arn, "the refused request changed the subscribed topic"
    assert sorted(after["BackupVaultEvents"]) == sorted(_INDEX_EVENTS), (
        f"the refused request changed the subscribed events to {after['BackupVaultEvents']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
