"""get-parameters-decrypt-without-kms-decrypt-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-decrypt-without-kms-decrypt-rejected"
GROUP = "parameter-store"
SERVICES = ["kms", "ssm"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_SESSION = "sim2real-batch-reader"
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
    """A decrypting GetParameters batch fails whole when the caller lacks kms:Decrypt on one
    member's key: no member is returned or listed invalid; granting that key returns both.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameters.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    """
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    # Keys first, so their deletion is scheduled after every parameter using them is gone.
    open_key = _new_key(ctx, kms, "granted")
    shut_key = _new_key(ctx, kms, "withheld")
    partition = open_key.split(":")[1]

    base = "/" + ctx.unique_name("sim2real-kmsbatch-")
    values = {f"{base}/granted": "sim2real-granted-value", f"{base}/withheld": "sim2real-withheld-value"}
    granted, withheld = list(values)
    for name, key in ((granted, open_key), (withheld, shut_key)):
        ssm.put_parameter(Name=name, Value=values[name], Type="SecureString", KeyId=key, Tags=_MARK)
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    param_arns = [f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter{n}" for n in values]

    role = ctx.unique_name("sim2real-kmsbatch-")
    trust = _policy({"Effect": "Allow", "Action": "sts:AssumeRole",
                     "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust, Tags=_MARK)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}")
    read = {"Effect": "Allow", "Action": "ssm:GetParameters", "Resource": param_arns}
    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=_policy(
        read, {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": open_key}))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="read"),
                             "NoSuchEntity"))
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"

    reader = ctx.client("ssm", creds=_reader_keys(sts, role_arn))

    # Positive control: the member under the granted key decrypts on its own.
    alone = _once_granted(lambda: reader.get_parameters(Names=[granted], WithDecryption=True))
    got = [(p["Name"], p["Value"]) for p in alone["Parameters"]]
    assert got == [(granted, values[granted])], f"the granted member alone read back {got!r}"
    sealed = reader.get_parameters(Names=[granted, withheld], WithDecryption=False)
    sealed_names = sorted((p["Name"], p["Value"] == values[p["Name"]]) for p in sealed["Parameters"])
    assert sealed_names == [(granted, False), (withheld, False)], (
        f"the undecrypted batch returned {sealed_names!r}, expected both members as ciphertext")

    refused = _refusal(lambda: reader.get_parameters(Names=[granted, withheld], WithDecryption=True),
                       caller, shut_key)
    assert refused == _DENIED, f"the batch with one withheld key answered {refused!r}"

    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=_policy(
        read, {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": [open_key, shut_key]}))
    both = _once_granted(lambda: reader.get_parameters(Names=[granted, withheld], WithDecryption=True))
    pairs = sorted((p["Name"], p["Value"]) for p in both["Parameters"])
    assert pairs == sorted(values.items()), f"after granting both keys the batch returned {pairs!r}"
    assert both["InvalidParameters"] == [], (
        f"after granting both keys InvalidParameters was {both['InvalidParameters']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
