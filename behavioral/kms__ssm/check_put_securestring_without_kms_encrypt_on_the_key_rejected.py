"""put-securestring-without-kms-encrypt-on-the-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-securestring-without-kms-encrypt-on-the-key-rejected"
GROUP = "parameter-store-encryption"
SERVICES = ["kms", "ssm"]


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


def _denial(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {accepted!r}")


def _until_allowed(ctx, fn, denied: str = "AccessDeniedException"):
    """Call ``fn``, retrying the ``denied`` code while a new IAM grant propagates."""
    deadline = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 120.0) - 60.0))
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != denied or attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable: the last attempt either returns or raises")


def _kms_part(message: str) -> str:
    """The relayed KMS denial without the relaying client's " (Service: ..." transport suffix."""
    return message.split(" (Service: ", 1)[0]


def _role_policy(param_arn: str, key_arn: str, kms_actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:AddTagsToResource"],
             "Resource": param_arn},
            {"Effect": "Allow", "Action": kms_actions, "Resource": key_arn},
        ],
    })


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        _schedule_key_deletion(kms, **kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PutParameter of a SecureString uses the caller's kms:Encrypt on the named key: a caller
    allowed ssm:PutParameter but not kms:Encrypt is refused and nothing is written.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    account = sts.get_caller_identity()["Account"]

    key_arn = kms.create_key(
        Description="sim2real-xsvc parameter writer key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, 
        _teardown(
            lambda: _schedule_key_deletion_checked(kms, KeyId=key_arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )

    name = ctx.unique_name("sim2real-xsvc-writer-")
    param_arn = f"arn:aws:ssm:{ctx.region}:{account}:parameter/{name}"

    role = ctx.unique_name("sim2real-xsvc-writer-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{account}:root"}}],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="writer",
        PolicyDocument=_role_policy(param_arn, key_arn, ["kms:Decrypt"]),
    )
    _on_cleanup(ctx, 
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="writer"),
                  "NoSuchEntity")
    )
    _on_cleanup(ctx, _teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    creds = _until_allowed(
        ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="writer"), "AccessDenied"
    )["Credentials"]
    writer = ctx.client("ssm", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    session_arn = f"arn:aws:sts::{account}:assumed-role/{role}/writer"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    # Positive control: the role's ssm:PutParameter works for a value no key protects.
    plain = _until_allowed(
        ctx, lambda: writer.put_parameter(Name=name, Value="plain-value", Type="String", Tags=tag)
    )
    assert plain["Version"] == 1, f"the String write produced version {plain['Version']!r}"
    ssm.delete_parameter(Name=name)

    refused = _denial(
        lambda: writer.put_parameter(
            Name=name, Value="secret-value", Type="SecureString", KeyId=key_arn, Tags=tag
        )
    )
    refused = (refused[0], _kms_part(refused[1]))
    expected = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: kms:Encrypt on resource: {key_arn} "
        "because no identity-based policy allows the kms:Encrypt action",
    )
    assert refused == expected, (
        f"a SecureString write by a role without kms:Encrypt gave {refused!r}, expected {expected!r}"
    )

    absent = _denial(lambda: ssm.get_parameter(Name=name))
    assert absent == ("ParameterNotFound", ""), (
        f"the refused write left a parameter behind: GetParameter gave {absent!r}"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName="writer",
        PolicyDocument=_role_policy(param_arn, key_arn, ["kms:Decrypt", "kms:Encrypt"]),
    )
    written = _until_allowed(
        ctx,
        lambda: writer.put_parameter(
            Name=name, Value="secret-value", Type="SecureString", KeyId=key_arn, Tags=tag
        ),
    )
    assert written["Version"] == 1, f"the granted write produced version {written['Version']!r}"

    read = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
    assert (read["Type"], read["Value"]) == ("SecureString", "secret-value"), (
        f"after kms:Encrypt was granted the parameter reads {read['Type']!r} {read['Value']!r}"
    )
    described = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}]
    )["Parameters"]
    assert [p.get("KeyId") for p in described] == [key_arn], (
        f"DescribeParameters lists key ids {[p.get('KeyId') for p in described]!r}, "
        f"expected [{key_arn!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
