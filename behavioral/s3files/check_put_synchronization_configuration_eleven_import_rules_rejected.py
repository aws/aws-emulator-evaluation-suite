"""put-synchronization-configuration-eleven-import-rules-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-synchronization-configuration-eleven-import-rules-rejected"
GROUP = "limits"
SERVICES = ["s3files"]

_MAX_IMPORT_RULES = 10
_FAILED_STATES = ("error", "misconfigured", "deleting", "deleted")


def _import_rules(count: int, *, size_step: int) -> list[dict]:
    """``count`` import rules: the required root rule (prefix ``""``) plus distinct lane prefixes."""
    triggers = ("ON_FILE_ACCESS", "ON_DIRECTORY_FIRST_ACCESS")
    return [
        {
            "prefix": f"lane{n:02d}/" if n else "",
            "trigger": triggers[n % 2],
            "sizeLessThan": size_step * (n + 1),
        }
        for n in range(count)
    ]


def _by_prefix(rules) -> list[dict]:
    return sorted(rules, key=lambda r: r["prefix"])


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _versioned_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-behav-s3f-lim-").lower()
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                doomed = [
                    {"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
                ]
                if doomed:
                    s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _file_system_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-s3f-lim-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "elasticfilesystem.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        try:
            iam.delete_role(RoleName=role)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_role)
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "s3:ListBucket", "s3:ListBucketVersions", "s3:GetObject*", "s3:PutObject*",
                "s3:DeleteObject*", "s3:AbortMultipartUpload",
            ],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-access", PolicyDocument=json.dumps(access))

    def drop_policy() -> None:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="bucket-access")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_policy)
    return arn


def _remove_file_system(s3files, fs_id: str) -> None:
    """Delete the file system and wait until it reads gone, so its role and bucket outlive it."""
    try:
        s3files.delete_file_system(fileSystemId=fs_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 240.0
    while True:
        try:
            status = s3files.get_file_system(fileSystemId=fs_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"file system still {status!r} 240s after its delete")
        time.sleep(2)


def _available_file_system(ctx, bucket: str, role_arn: str) -> str:
    s3files = ctx.client("s3files")
    fs_id = None
    for attempt in range(8):
        try:
            fs_id = s3files.create_file_system(
                bucket=f"arn:aws:s3:::{bucket}",
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["fileSystemId"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by the service; nothing else is retried.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda fid=fs_id: _remove_file_system(s3files, fid))
    left = ctx.time_left()
    cap = 300.0 if left is None else max(5.0, min(300.0, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        status = s3files.get_file_system(fileSystemId=fs_id)["status"]
        if status == "available":
            return fs_id
        # Any intermediate state is waited out; only one that never leads to 'available' ends it.
        assert status not in _FAILED_STATES, f"file system reached {status!r} instead of 'available'"
        if time.monotonic() > deadline:
            raise AssertionError(f"file system still {status!r} after {cap:.0f}s")
        time.sleep(2)


def _read_until(s3files, fs_id: str, settled) -> dict:
    """The synchronization configuration once ``settled(config)`` holds, read at most ten times."""
    config = {}
    for attempt in range(10):
        config = s3files.get_synchronization_configuration(fileSystemId=fs_id)
        if settled(config):
            return config
        time.sleep(min(2 ** attempt * 0.5, 2.0))
    return config


def _rule_text(rule: dict) -> str:
    return (
        f"ImportDataRule(prefix={rule['prefix']}, trigger={rule['trigger']}, "
        f"sizeLessThan={rule['sizeLessThan']})"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A synchronization configuration holds at most ten import rules: ten are stored and read back,
    an eleventh is refused with the stored configuration and its version left untouched.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3Files_PutSynchronizationConfiguration.html
    """
    s3files = ctx.client("s3files")
    bucket = _versioned_bucket(ctx)
    role_arn = _file_system_role(ctx, bucket)
    fs_id = _available_file_system(ctx, bucket, role_arn)
    expiration = [{"daysAfterLastAccess": 14}]

    at_limit = _import_rules(_MAX_IMPORT_RULES, size_step=4096)
    s3files.put_synchronization_configuration(
        fileSystemId=fs_id, importDataRules=at_limit, expirationDataRules=expiration
    )
    stored = _read_until(
        s3files, fs_id, lambda c: _by_prefix(c.get("importDataRules", [])) == _by_prefix(at_limit)
    )
    assert _by_prefix(stored["importDataRules"]) == _by_prefix(at_limit), (
        f"the ten-rule configuration read back as {stored['importDataRules']!r}"
    )
    version = stored["latestVersionNumber"]

    over_limit = _import_rules(_MAX_IMPORT_RULES + 1, size_step=8192)
    code, message = _refusal(lambda: s3files.put_synchronization_configuration(
        fileSystemId=fs_id, latestVersionNumber=version,
        importDataRules=over_limit, expirationDataRules=expiration,
    ))
    assert code == "ValidationException", f"eleven import rules answered {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value '["
        + ", ".join(_rule_text(r) for r in over_limit)
        + "]' at 'importDataRules' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_IMPORT_RULES}"
    )
    assert message == expected, f"eleven import rules refused with {message!r}, expected {expected!r}"

    after_refusal = s3files.get_synchronization_configuration(fileSystemId=fs_id)
    assert after_refusal["latestVersionNumber"] == version, (
        f"the refused update moved the version from {version!r} to "
        f"{after_refusal['latestVersionNumber']!r}"
    )
    assert _by_prefix(after_refusal["importDataRules"]) == _by_prefix(at_limit), (
        f"the refused update changed the stored rules to {after_refusal['importDataRules']!r}"
    )

    # The same update trimmed to ten rules is the accepted neighbour of the refused one.
    trimmed = over_limit[:_MAX_IMPORT_RULES]
    s3files.put_synchronization_configuration(
        fileSystemId=fs_id, latestVersionNumber=version,
        importDataRules=trimmed, expirationDataRules=expiration,
    )
    final = _read_until(s3files, fs_id, lambda c: c.get("latestVersionNumber") != version)
    assert _by_prefix(final["importDataRules"]) == _by_prefix(trimmed), (
        f"the trimmed ten-rule update read back as {final['importDataRules']!r}"
    )
    assert final["latestVersionNumber"] != version, (
        f"the accepted update left the version at {final['latestVersionNumber']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
