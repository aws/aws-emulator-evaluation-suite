"""create-log-group-with-rsa-key-rejected-and-group-absent."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-log-group-with-rsa-key-rejected-and-group-absent"
GROUP = "key-spec"
SERVICES = ["kms", "logs"]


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


def _until(ctx, what, probe, floor_s=15.0, cap_s=120.0):
    """Return ``probe()``'s first truthy value; raise once the bounded wait runs out."""
    stop = time.monotonic() + cap_s
    while True:
        value = probe()
        if value:
            return value
        left = ctx.time_left()
        if time.monotonic() > stop or (left is not None and left < floor_s):
            raise AssertionError(f"gave up after {cap_s:.0f}s waiting for {what}")
        time.sleep(2)


def _code_and_message(call):
    """The refusal ``call`` raises as ``(code, message)``; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _key_policy(partition, account, region):
    owner = {"Sid": "AccountOwner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"}
    service = {"Sid": "CloudWatchLogsUse", "Effect": "Allow",
               "Principal": {"Service": f"logs.{region}.amazonaws.com"},
               "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                          "kms:GenerateDataKey*", "kms:Describe*"],
               "Resource": "*",
               "Condition": {"ArnLike": {"kms:EncryptionContext:aws:logs:arn":
                                         f"arn:{partition}:logs:{region}:{account}:log-group:*"}}}
    return json.dumps({"Version": "2012-10-17", "Statement": [owner, service]})


def _make_key(ctx, kms, policy, spec):
    arn = kms.create_key(
        Description=f"sim2real-xsvc {spec} key offered to CreateLogGroup",
        KeyUsage="ENCRYPT_DECRYPT", KeySpec=spec, Policy=policy,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]

    def retire(k=arn):
        try:
            _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    _on_cleanup(ctx, retire)
    return arn


def _listed(logs, name):
    """The DescribeLogGroups entry named exactly ``name``, or None."""
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for entry in page["logGroups"]:
            if entry["logGroupName"] == name:
                return entry
    return None


def _remove_group(ctx, logs, name):
    """Delete ``name`` if it exists and wait until it is unlisted, before its key is retired."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(ctx, f"{name!r} to be unlisted", lambda: _listed(logs, name) is None, 10.0, 60.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateLogGroup naming an RSA encryption key is refused and creates no group; the same name
    with a symmetric key under the same policy creates a group that reports that key.
    """
    _FAILED_TEARDOWNS.clear()
    logs = ctx.client("logs")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    policy = _key_policy(partition, ctx.account, ctx.region)

    rsa_key = _make_key(ctx, kms, policy, "RSA_3072")
    sym_key = _make_key(ctx, kms, policy, "SYMMETRIC_DEFAULT")

    name = ctx.unique_name("sim2real-xsvc-rsa-create-")
    # Registered before the refused create, so a target that accepts it still removes the group.
    _on_cleanup(ctx, lambda n=name: _remove_group(ctx, logs, n))

    refused = _code_and_message(lambda: logs.create_log_group(
        logGroupName=name, kmsKeyId=rsa_key, tags={"sim2real": CHECK}))
    want = ("InvalidParameterException",
            "Invalid key usage specified, only encrypt/decrypt are supported.")
    assert refused == want, f"CreateLogGroup with an RSA_3072 key answered {refused!r}, expected {want!r}"

    stray = _listed(logs, name)
    assert stray is None, f"the refused CreateLogGroup still left a group behind: {stray!r}"
    missing = _code_and_message(lambda: logs.create_log_stream(logGroupName=name,
                                                                 logStreamName="probe"))
    assert missing == ("ResourceNotFoundException", "The specified log group does not exist."), (
        f"a stream under the refused group answered {missing!r}")

    logs.create_log_group(logGroupName=name, kmsKeyId=sym_key, tags={"sim2real": CHECK})
    entry = _until(ctx, "the symmetric-keyed group to list", lambda: _listed(logs, name))
    assert entry.get("kmsKeyId") == sym_key, (
        f"the group created with the symmetric key reports kmsKeyId {entry.get('kmsKeyId')!r}")
    assert entry["arn"].startswith(f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{name}"), (
        f"the created group reports arn {entry['arn']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
