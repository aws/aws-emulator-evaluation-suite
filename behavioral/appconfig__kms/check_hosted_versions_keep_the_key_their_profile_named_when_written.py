"""hosted-versions-keep-the-key-their-profile-named-when-written."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-versions-keep-the-key-their-profile-named-when-written"
GROUP = "encryption"
SERVICES = ["appconfig", "kms"]

_MARK = {"sim2real": CHECK}
_ID = re.compile(r"[a-z0-9]{4,7}")  # the model's pattern for AppConfig ids
_PROPAGATING = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException")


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


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key's deletion; a key already pending deletion counts only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _new_key(ctx, kms, purpose: str) -> str:
    """A symmetric key of the check's own, retired last; returns its ARN."""
    meta = kms.create_key(
        Description=f"sim2real {CHECK} {purpose}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _schedule_key_deletion(kms, kid))
    arn = meta["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(meta['KeyId'])}", arn
    ), f"CreateKey returned an ARN of an unexpected form: {arn!r}"
    return arn


def _retry_while(fn, codes: tuple[str, ...]):
    """Call ``fn``, retrying while it fails with one of ``codes``; at most 10 attempts."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            # IAM changes made moments ago reach new sessions after a short delay.
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A hosted version keeps the key identifier its profile held when written (an alias as its
    alias ARN) and the key it resolved to then, so after an alias move a reader of the new key reads
    only later versions; a key change or an emptied identifier binds only later versions too.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    first_key = _new_key(ctx, kms, "first")
    alias = "alias/" + ctx.unique_name("sim2real-xsvc-hvk-")
    kms.create_alias(AliasName=alias, TargetKeyId=first_key)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))
    second_key = _new_key(ctx, kms, "second")

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-hvka-"), Tags=_MARK)["Id"]
    assert _ID.fullmatch(app), f"CreateApplication returned an id of an unexpected form: {app!r}"
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    created = ac.create_configuration_profile(
        ApplicationId=app, Name="keyed-profile", LocationUri="hosted", Type="AWS.Freeform",
        KmsKeyIdentifier=alias, Tags=_MARK,
    )
    profile = created["Id"]
    assert _ID.fullmatch(profile), f"the profile was given an id of an unexpected form: {profile!r}"
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    partition = first_key.split(":")[1]
    alias_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:{alias}"
    assert (created["KmsKeyIdentifier"], created["KmsKeyArn"]) == (alias, alias_arn), (
        "a profile created with an alias reported identifier and key "
        f"{(created.get('KmsKeyIdentifier'), created.get('KmsKeyArn'))!r}"
    )

    def write(doc: dict) -> int:
        number = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile,
            Content=json.dumps(doc).encode(), ContentType="application/json",
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda n=number: ac.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))
        return number

    def read(number: int) -> tuple[str | None, dict]:
        got = ac.get_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number)
        return got.get("KmsKeyArn"), json.loads(got["Content"].read())

    v1 = write({"stage": "first"})
    first_read = read(v1)
    assert first_read == (alias_arn, {"stage": "first"}), (
        f"version {v1}, written under the alias, read back as {first_read!r}"
    )

    # Move the alias, then write again through the same profile, which still names the alias.
    kms.update_alias(AliasName=alias, TargetKeyId=second_key)
    v2 = write({"stage": "second"})
    got_v2 = read(v2)
    assert got_v2 == (alias_arn, {"stage": "second"}), (
        f"version {v2}, written after the alias moved, read back as {got_v2!r}"
    )

    # A reader that may decrypt only with the second key tells the two versions' keys apart.
    role = ctx.unique_name("sim2real-xsvc-hvkr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
    }]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
    iam.put_role_policy(RoleName=role, PolicyName="second-key-reader", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "appconfig:GetHostedConfigurationVersion",
             "Resource": [app_arn, f"{app_arn}/*"]},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": second_key},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="second-key-reader"),
        "NoSuchEntity"))
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    session = _retry_while(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="second-key-reader"),
        _PROPAGATING)
    caller = session["AssumedRoleUser"]["Arn"]
    assert caller == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/second-key-reader", (
        f"the reader session has an identity of an unexpected form: {caller!r}"
    )
    keys = session["Credentials"]
    reader = ctx.client("appconfig", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    def read_as_reader(number: int) -> dict:
        got = reader.get_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number)
        return json.loads(got["Content"].read())

    later = _retry_while(lambda: read_as_reader(v2), _PROPAGATING + ("BadRequestException",))
    assert later == {"stage": "second"}, (
        f"the second-key reader read version {v2} as {later!r}"
    )
    try:
        earlier = read_as_reader(v1)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"the second-key reader read version {v1} as {earlier!r}")
    # The relayed KMS denial names the key that encrypted the version; its request id varies.
    head = (
        f"User: {caller} is not authorized to perform: kms:Decrypt on resource: {first_key} "
        "because no identity-based policy allows the kms:Decrypt action "
    )
    tail = "; Proxy: null)"
    assert (code, message.startswith(head), message.endswith(tail)) == (
        "BadRequestException", True, True
    ), f"version {v1}, written before the alias moved, refused the reader with {(code, message)!r}"
    got_v1 = read(v1)
    assert got_v1 == (alias_arn, {"stage": "first"}), (
        f"version {v1} must keep its key and content after the alias moved, read {got_v1!r}"
    )

    updated = ac.update_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=profile, KmsKeyIdentifier=second_key)
    assert updated["KmsKeyArn"] == second_key, (
        f"after naming the second key the profile reports key {updated.get('KmsKeyArn')!r}"
    )
    v3 = write({"stage": "third"})
    got_v3 = read(v3)
    assert got_v3 == (second_key, {"stage": "third"}), (
        f"version {v3}, written after the key change, read back as {got_v3!r}"
    )

    cleared = ac.update_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=profile, KmsKeyIdentifier="")
    assert "KmsKeyArn" not in cleared, (
        f"an emptied identifier left the profile reporting key {cleared.get('KmsKeyArn')!r}"
    )
    v4 = write({"stage": "fourth"})
    got_v4 = read(v4)
    assert got_v4 == (None, {"stage": "fourth"}), (
        f"version {v4}, written with no profile key, read back as {got_v4!r}"
    )

    listed = {
        item["VersionNumber"]: item.get("KmsKeyArn")
        for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app, ConfigurationProfileId=profile)
        for item in page["Items"]
    }
    assert listed == {v1: alias_arn, v2: alias_arn, v3: second_key, v4: None}, (
        f"the version list reports keys {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
