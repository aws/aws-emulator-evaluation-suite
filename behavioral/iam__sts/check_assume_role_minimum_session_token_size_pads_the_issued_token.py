"""assume-role-minimum-session-token-size-pads-the-issued-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-minimum-session-token-size-pads-the-issued-token"
GROUP = "credential-issuance"
SERVICES = ["iam", "sts"]


def _assumable_role(ctx, iam, sts):
    account_id = sts.get_caller_identity()["Account"]
    role_name = ctx.unique_name("sim2real-behav-mintoksize-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust_policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return role_arn


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assume_once_propagated(sts, **kwargs):
    """``assume_role(**kwargs)``, retried while the fresh trust policy has not yet propagated."""
    deadline = time.monotonic() + 30.0
    last_code = None
    while time.monotonic() < deadline:
        try:
            return sts.assume_role(**kwargs)
        except ClientError as exc:
            last_code = exc.response.get("Error", {}).get("Code")
            if last_code != "AccessDenied":
                raise
            time.sleep(2.0)
    raise AssertionError(f"assume_role never became permitted within 30s; last code {last_code!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A MinimumSessionTokenSize of 2048 on AssumeRole pads a smaller session token to exactly
    2048 bytes with SessionTokenUtilization 50 (of the 4096-byte maximum), and the padded token
    still authenticates as the assumed role.

    Reference: https://docs.aws.amazon.com/sdk-for-kotlin/api/latest/sts/aws.sdk.kotlin.services.sts.model/-assume-role-request/minimum-session-token-size.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_arn = _assumable_role(ctx, iam, sts)

    bare = _assume_once_propagated(
        sts, RoleArn=role_arn, RoleSessionName=ctx.unique_name("sim2real-bare-")
    )
    bare_size = bare["SessionTokenSize"]
    assert bare_size < 2048, (
        f"a token issued with no MinimumSessionTokenSize is expected below the 2048-byte floor "
        f"this check requests, got SessionTokenSize={bare_size!r}"
    )

    floored = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName=ctx.unique_name("sim2real-floored-"),
        MinimumSessionTokenSize=2048,
    )
    floored_creds = floored["Credentials"]
    # Padding fills the token to exactly the requested floor; 2048 of the 4096-byte maximum is 50%.
    got = (floored["SessionTokenSize"], floored["SessionTokenUtilization"])
    assert got == (2048, 50), (
        f"a MinimumSessionTokenSize=2048 request must pad the token to exactly 2048 bytes at "
        f"SessionTokenUtilization 50, got (SessionTokenSize, SessionTokenUtilization)={got!r}"
    )

    assumed_client = ctx.client(
        "sts",
        creds={
            "aws_access_key_id": floored_creds["AccessKeyId"],
            "aws_secret_access_key": floored_creds["SecretAccessKey"],
            "aws_session_token": floored_creds["SessionToken"],
        },
    )
    identity = assumed_client.get_caller_identity()
    assert identity["Arn"] == floored["AssumedRoleUser"]["Arn"], (
        f"the padded token must authenticate as the role it was issued for: "
        f"{identity['Arn']!r} != {floored['AssumedRoleUser']['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
