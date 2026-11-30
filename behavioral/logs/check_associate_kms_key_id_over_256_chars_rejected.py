"""associate-kms-key-id-over-256-chars-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-kms-key-id-over-256-chars-rejected"
GROUP = "kms-key-id-length"
SERVICES = ["logs"]

ID_MAX = 256


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _key_of(logs, group: str):
    found = [
        g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    ]
    assert len(found) == 1, f"DescribeLogGroups listed {len(found)} groups named as created"
    return found[0].get("kmsKeyId")


def _delete_group(logs, group: str, budget_s: float) -> None:
    """Delete the group and wait until it no longer lists, so its key outlives it."""
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while any(
        g["logGroupName"] == group
        for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    ):
        if time.monotonic() >= deadline:
            raise AssertionError(f"the log group still lists {budget_s}s after its delete")
        time.sleep(2.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """AssociateKmsKey takes a key identifier of up to 256 characters: an alias ARN of exactly 256
    encrypts the group, which then stores and returns events, while one of 257 is refused unstored.
    """
    _FAILED_TEARDOWNS.clear()
    logs = ctx.client("logs")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    group = ctx.unique_name("sim2real-behav-lgkeylen-")
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "LogsEncryptsThisGroup",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
                "Action": [
                    "kms:Encrypt*",
                    "kms:Decrypt*",
                    "kms:ReEncrypt*",
                    "kms:GenerateDataKey*",
                    "kms:Describe*",
                ],
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": group_arn}},
            },
        ],
    }
    key_id = kms.create_key(
        Description="sim2real key for a log group key-identifier length bound",
        Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    # Registered first so it runs last, after the group using the key is deleted.
    _on_cleanup(ctx,
        _teardown(
            lambda: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7),
            "NotFoundException",
        )
    )

    arn_prefix = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:"
    stem = ctx.unique_name("alias/sim2real-keylen-")
    pad = ID_MAX - len(arn_prefix) - len(stem)
    at_limit = stem + "x" * pad
    over_limit = at_limit + "x"
    for alias in (at_limit, over_limit):
        kms.create_alias(AliasName=alias, TargetKeyId=key_id)
        _on_cleanup(ctx,
            _teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException")
        )

    # A new alias can take moments to appear in ListAliases.
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 120))
    while True:
        listed = {
            a["AliasName"]: a["AliasArn"] for a in kms.list_aliases(KeyId=key_id)["Aliases"]
        }
        if (at_limit in listed and over_limit in listed) or time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    arn_at, arn_over = listed.get(at_limit), listed.get(over_limit)
    assert arn_at and arn_over, (
        f"ListAliases for the key lists the shorter alias: {arn_at is not None}, "
        f"the longer: {arn_over is not None}"
    )
    assert (len(arn_at), len(arn_over)) == (ID_MAX, ID_MAX + 1), (
        f"the alias ARNs are {len(arn_at)} and {len(arn_over)} characters, want 256 and 257"
    )

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    _on_cleanup(ctx, lambda: _delete_group(logs, group, 40.0))

    code, msg = _refused(lambda: logs.associate_kms_key(logGroupName=group, kmsKeyId=arn_over))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'kmsKeyId' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    )
    assert (code, msg) == want, f"a 257-character kmsKeyId gave {(code, msg)!r}, want {want!r}"
    stored = _key_of(logs, group)
    assert stored is None, f"after the refusal the group carries a kmsKeyId of {len(stored)} chars"

    logs.associate_kms_key(logGroupName=group, kmsKeyId=arn_at)
    stored = _key_of(logs, group)
    assert stored == arn_at, (
        f"after associating the 256-character alias ARN the group's kmsKeyId is {stored!r}"
    )

    stream = "events"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    body = f"encrypted-event-{ctx.unique_name('m-')}"
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": body}],
    )
    seen: list[str] = []
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 60))
    while True:
        seen = [
            e["message"]
            for e in logs.get_log_events(
                logGroupName=group, logStreamName=stream, startFromHead=True
            )["events"]
        ]
        if seen or time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert seen == [body], f"the encrypted group returned {seen!r}, want the one event written"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
