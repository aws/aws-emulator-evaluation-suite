"""parameter-history-decrypt-with-one-version-key-withheld-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-history-decrypt-with-one-version-key-withheld-rejected"
GROUP = "parameter-store"
SERVICES = ["kms", "ssm"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_SESSION = "sim2real-history-reader"
_REQUEST_ID = re.compile(r"Request ID: [0-9a-fA-F-]+;")
#: KMS's identity-policy denial as SSM relays it, with the caller, key and request id masked.
_DENIED = (
    "AccessDeniedException",
    "User: {caller} is not authorized to perform: kms:Decrypt on resource: {key} because no "
    "identity-based policy allows the kms:Decrypt action (Service: AWSKMS; Status Code: 400; "
    "Error Code: AccessDeniedException; Request ID: {request_id}; Proxy: null)",
)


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


def _refusal(fn, caller: str, key: str) -> tuple:
    """``(code, message)`` of the refused call with caller, key and request id masked."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        msg = err.get("Message", "").replace(caller, "{caller}").replace(key, "{key}")
        return err.get("Code"), _REQUEST_ID.sub("Request ID: {request_id};", msg)
    raise AssertionError(f"the decrypting read was expected to be refused but returned {reply!r}")


def _reader_keys(sts, arn: str) -> dict:
    """Session keys for the reader role; a new role's trust can take a moment to apply."""
    pause = 2.0
    for attempt in range(10):
        try:
            keys = sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": keys["AccessKeyId"],
                    "aws_secret_access_key": keys["SecretAccessKey"],
                    "aws_session_token": keys["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("the reader role could not be assumed")


def _once_granted(fn):
    """Run ``fn`` until the role's inline policy reaches SSM and KMS (bounded, backs off)."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("the reader role's policy never took effect")


def _new_key(ctx, kms, label: str) -> str:
    """A symmetric key of this check's, scheduled for deletion last; returns its ARN."""
    meta = kms.create_key(Description=f"sim2real {CHECK} {label}",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    arn = meta["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/[0-9a-f-]{{36}}", arn), (
        f"CreateKey returned an ARN of unexpected shape: {arn!r}")
    ctx.on_cleanup(lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    return arn


def _policy(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetParameterHistory decrypts each version under the key it was written with, so a caller
    lacking kms:Decrypt on one version's key is refused the whole decrypted history.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameterHistory.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    """
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    # Keys first, so their deletion is scheduled after the parameter using them is gone.
    first_key = _new_key(ctx, kms, "first-version")
    second_key = _new_key(ctx, kms, "second-version")
    partition = first_key.split(":")[1]

    name = "/" + ctx.unique_name("sim2real-kmshist-")
    first, second = "sim2real-history-first", "sim2real-history-second"
    ssm.put_parameter(Name=name, Value=first, Type="SecureString", KeyId=first_key, Tags=_MARK)
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    bumped = ssm.put_parameter(Name=name, Value=second, Type="SecureString", KeyId=second_key,
                               Overwrite=True)
    assert bumped["Version"] == 2, f"the overwrite under a second key reported version {bumped['Version']!r}"
    param_arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter{name}"

    role = ctx.unique_name("sim2real-kmshist-")
    trust = _policy({"Effect": "Allow", "Action": "sts:AssumeRole",
                     "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust, Tags=_MARK)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}")
    read = {"Effect": "Allow", "Action": ["ssm:GetParameterHistory", "ssm:GetParameter"],
            "Resource": param_arn}
    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=_policy(
        read, {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": second_key}))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="read"),
                             "NoSuchEntity"))
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"

    reader = ctx.client("ssm", creds=_reader_keys(sts, role_arn))

    # Positive control: the current version, under the granted key, decrypts.
    current = _once_granted(lambda: reader.get_parameter(Name=name, WithDecryption=True))["Parameter"]
    assert (current["Version"], current["Value"]) == (2, second), (
        f"the current version read back as {(current['Version'], current['Value'])!r}")
    sealed = reader.get_parameter_history(Name=name, WithDecryption=False)["Parameters"]
    shape = sorted((v["Version"], v["KeyId"], v["Value"] in (first, second)) for v in sealed)
    assert shape == [(1, first_key, False), (2, second_key, False)], (
        f"the undecrypted history read {shape!r}, expected two ciphertext versions under their own keys")

    refused = _refusal(lambda: reader.get_parameter_history(Name=name, WithDecryption=True),
                       caller, first_key)
    assert refused == _DENIED, f"the history with version 1's key withheld answered {refused!r}"

    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=_policy(
        read, {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": [first_key, second_key]}))
    opened = _once_granted(lambda: reader.get_parameter_history(Name=name, WithDecryption=True))
    plain = sorted((v["Version"], v["Value"]) for v in opened["Parameters"])
    assert plain == [(1, first), (2, second)], (
        f"with both keys granted the history decrypted to {plain!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
