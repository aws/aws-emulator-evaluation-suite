"""refreshed-role-session-gets-a-new-access-key-and-the-earlier-one-keeps-working."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refreshed-role-session-gets-a-new-access-key-and-the-earlier-one-keeps-working"
GROUP = "session-refresh"
SERVICES = ["sts"]

_SESSION = "refresh-me"
# AccessKeyIdType: length 16..128, word characters; temporary keys are documented as ASIA keys.
_TEMP_KEY = re.compile(r"ASIA\w{12,124}")
# accessKeySecretType and tokenType carry no length bound: a non-empty run of non-space characters.
_OPAQUE = re.compile(r"\S+")


def _drop(undo, *gone_codes: str):
    """A cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _once_visible(fn, code: str, what: str):
    """``fn()``, retried a bounded few times while IAM still answers ``code`` for a new identity."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise AssertionError(
                    f"{what} was refused with {exc.response['Error']['Code']!r}") from exc
        time.sleep(min(1.5 * (attempt + 1), 8.0))  # poll-interval: IAM propagation backoff
    raise AssertionError(f"{what}: retries exhausted")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Assuming the same role again under the same session name issues a new access key for the
    same assumed-role principal, and the earlier credentials stay valid beside the new ones.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_use-resources.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    account = ctx.account
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-refresh-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_id = created["RoleId"]
    assert re.fullmatch(r"AROA[A-Z0-9]{17}", role_id), f"RoleId has an unexpected shape: {role_id!r}"

    first = _once_visible(
        lambda: sts.assume_role(RoleArn=created["Arn"], RoleSessionName=_SESSION),
        "AccessDenied", "the first AssumeRole")
    second = sts.assume_role(RoleArn=created["Arn"], RoleSessionName=_SESSION)

    principal = f"arn:{partition}:sts::{account}:assumed-role/{role}/{_SESSION}"
    for label, answer in (("first", first), ("second", second)):
        user = answer["AssumedRoleUser"]
        assert user["Arn"] == principal, f"the {label} session is {user['Arn']!r}"
        assert user["AssumedRoleId"] == f"{role_id}:{_SESSION}", (
            f"the {label} AssumedRoleId is {user['AssumedRoleId']!r}"
        )
        assert _TEMP_KEY.fullmatch(answer["Credentials"]["AccessKeyId"]), (
            f"the {label} AccessKeyId is not a temporary key of {len(answer['Credentials']['AccessKeyId'])} "
            "characters"
        )
        for field in ("SecretAccessKey", "SessionToken"):
            value = answer["Credentials"][field]
            assert isinstance(value, str) and _OPAQUE.fullmatch(value), (
                f"the {label} {field} is not a non-empty string ({type(value).__name__}, "
                f"{len(value) if isinstance(value, str) else 0} characters)"
            )

    c1, c2 = first["Credentials"], second["Credentials"]
    assert c1["AccessKeyId"] != c2["AccessKeyId"], "the refresh reused the earlier access key id"
    assert c1["SecretAccessKey"] != c2["SecretAccessKey"], "the refresh reused the earlier secret"
    assert c1["SessionToken"] != c2["SessionToken"], "the refresh reused the earlier session token"
    assert c2["Expiration"] >= c1["Expiration"], (
        f"the refreshed credentials expire before the earlier ones: {c2['Expiration']!r} < "
        f"{c1['Expiration']!r}"
    )

    # Each key resolves to this account on its own.
    for label, creds in (("first", c1), ("second", c2)):
        info = sts.get_access_key_info(AccessKeyId=creds["AccessKeyId"])
        assert info["Account"] == account, (
            f"GetAccessKeyInfo of the {label} key named another account shape: {info['Account']!r}"
        )

    # Both sets authenticate as the one principal; the refresh revoked nothing.
    seen = {}
    for label, creds in (("second", c2), ("first", c1)):
        session = ctx.client("sts", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        })
        seen[label] = _once_visible(
            session.get_caller_identity, "InvalidClientTokenId", f"the {label} credentials")
    for label, who in seen.items():
        assert who["Arn"] == principal, f"the {label} credentials resolved to {who['Arn']!r}"
        assert who["UserId"] == f"{role_id}:{_SESSION}", (
            f"the {label} credentials have UserId {who['UserId']!r}"
        )
        assert who["Account"] == account, f"the {label} credentials named account {who['Account']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
