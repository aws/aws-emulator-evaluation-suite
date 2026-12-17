"""hosted-version-by-a-caller-without-generate-data-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-by-a-caller-without-generate-data-key-rejected"
GROUP = "encryption"
SERVICES = ["appconfig", "kms"]

_MARK = {"sim2real": CHECK}
_ID = re.compile(r"[a-z0-9]{4,7}")  # the model's pattern for AppConfig ids
_NOT_YET = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException")
_DOC = json.dumps({"feature": "enabled"}).encode()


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write was expected to be refused but returned {got!r}")


def _writer_policy(app_arn: str, key_arn: str | None) -> str:
    """AppConfig hosted-version rights on one application, plus GenerateDataKey when given a key."""
    statements = [{
        "Effect": "Allow",
        "Action": ["appconfig:CreateHostedConfigurationVersion",
                   "appconfig:ListHostedConfigurationVersions"],
        "Resource": [app_arn, f"{app_arn}/*"],
    }]
    if key_arn is not None:
        statements.append({"Effect": "Allow", "Action": "kms:GenerateDataKey",
                           "Resource": key_arn})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _until_allowed(fn, what: str):
    """Call ``fn`` until the role's fresh permissions take effect; at most 10 attempts."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _NOT_YET or attempt == 9:
                raise
            # A role, policy or session minted moments ago may not be in effect yet.
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"{what} never became allowed")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Writing a hosted version under a profile's customer key needs kms:GenerateDataKey on that key
    for the caller: without it the write is refused and stores nothing, while the same caller writes
    to an unkeyed profile, and once the grant is added the identical write succeeds.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    meta = kms.create_key(Description=f"sim2real {CHECK}",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _schedule_key_deletion(kms, kid))
    key_arn = meta["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(meta['KeyId'])}",
        key_arn,
    ), f"CreateKey returned an ARN of an unexpected form: {key_arn!r}"
    partition = key_arn.split(":")[1]

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-gdka-"), Tags=_MARK)["Id"]
    assert _ID.fullmatch(app), f"CreateApplication returned an id of an unexpected form: {app!r}"
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"

    def profile(name: str, **extra) -> str:
        pid = ac.create_configuration_profile(
            ApplicationId=app, Name=name, LocationUri="hosted", Type="AWS.Freeform",
            Tags=_MARK, **extra,
        )["Id"]
        assert _ID.fullmatch(pid), f"profile {name} was given an id of an unexpected form: {pid!r}"
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app, ConfigurationProfileId=pid, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
        return pid

    keyed = profile("keyed-profile", KmsKeyIdentifier=key_arn)
    plain = profile("plain-profile")

    role = ctx.unique_name("sim2real-xsvc-gdkr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="writer",
                        PolicyDocument=_writer_policy(app_arn, None))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="writer"),
                             "NoSuchEntity"))

    session = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="writer"),
        "assuming the writer role")
    creds = session["Credentials"]
    caller = session["AssumedRoleUser"]["Arn"]
    assert caller == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/writer", (
        f"the assumed session reports an unexpected identity form: {caller!r}"
    )
    as_role = ctx.client("appconfig", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    def write(pid: str):
        return as_role.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=pid, Content=_DOC,
            ContentType="application/json")

    def versions(pid: str) -> list[int]:
        return [item["VersionNumber"]
                for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
                    ApplicationId=app, ConfigurationProfileId=pid)
                for item in page["Items"]]

    # Positive control: the role's AppConfig rights work on the profile that names no key.
    control = _until_allowed(lambda: write(plain), "writing to the unkeyed profile")["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=plain, VersionNumber=control),
        "ResourceNotFoundException"))
    assert versions(plain) == [control], f"the unkeyed profile lists {versions(plain)!r}"

    got = _refusal(lambda: write(keyed))
    # AppConfig relays KMS's own denial, whose request id no other call returns.
    head = (
        f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: "
        f"{key_arn} because no identity-based policy allows the kms:GenerateDataKey action "
        "(Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; Request ID: "
    )
    tail = "; Proxy: null)"
    code, message = got
    assert (code, message.startswith(head), message.endswith(tail)) == (
        "BadRequestException", True, True
    ), f"writing under the key without kms:GenerateDataKey returned {got!r}"
    left = versions(keyed)
    assert left == [], f"the refused write left versions {left!r}"

    iam.put_role_policy(RoleName=role, PolicyName="writer",
                        PolicyDocument=_writer_policy(app_arn, key_arn))
    written = None
    for attempt in range(10):
        try:
            written = write(keyed)
            break
        except ClientError as exc:
            # The added statement, like the session itself, can take a moment to take effect.
            if exc.response["Error"]["Code"] not in (got[0], *_NOT_YET) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    number = written["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=keyed, VersionNumber=number),
        "ResourceNotFoundException"))
    stored = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=keyed, VersionNumber=number)
    assert (stored.get("KmsKeyArn"), stored["Content"].read()) == (key_arn, _DOC), (
        f"the granted write stored key {stored.get('KmsKeyArn')!r} for version {number}"
    )
    assert versions(keyed) == [number], f"after the grant the keyed profile lists {versions(keyed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
