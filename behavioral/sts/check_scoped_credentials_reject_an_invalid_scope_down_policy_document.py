"""scoped-credentials-reject-an-invalid-scope-down-policy-document."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-reject-an-invalid-scope-down-policy-document"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_ACCESS_KEY = re.compile(r"^ASIA[A-Z0-9]{16}$")
_ROLE_ID = re.compile(r"^AROA[A-Z0-9]{16,}$")


def _refused(call) -> tuple[str, str, int]:
    """Code, message and HTTP status of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request was accepted instead of refused: {sorted(answer)!r}")


def _while_denied(ctx, call, attempts: int = 8):
    """Run ``call``, repeating it while IAM still answers AccessDenied for a fresh grant."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 300.0 if left is None else left
            last = attempt == attempts - 1 or left < pause + 45
            if exc.response["Error"]["Code"] != "AccessDenied" or last:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _sts_as(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials refuses a scope-down policy with a Principal, without statements or with
    an unknown Effect as MalformedPolicyDocument (400) naming the defect, and issues the valid one."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scope-doc-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    made = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]

    def _drop_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    assert _ROLE_ID.match(made["RoleId"]), f"RoleId has the shape {len(made['RoleId'])} chars"

    allow = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="narrow-own-session", PolicyDocument=json.dumps(allow))

    def _drop_inline(name=role):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="narrow-own-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_inline)

    session_name = ctx.unique_name("sim2real-doc-")
    session = _while_denied(
        ctx, lambda: sts.assume_role(RoleArn=made["Arn"], RoleSessionName=session_name)
    )
    assumed_arn = session["AssumedRoleUser"]["Arn"]
    expected_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session_name}"
    assert assumed_arn == expected_arn, f"AssumeRole returned an ARN of {len(assumed_arn)} chars"
    caller = _sts_as(ctx, session["Credentials"])

    statement = {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}

    # The legal neighbour: the same statement as a valid document is issued, keeping the identity.
    valid = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    issued = _while_denied(ctx, lambda: caller.get_scoped_credentials(Policy=valid))
    key_id = issued["Credentials"]["AccessKeyId"]
    assert _ACCESS_KEY.match(key_id), f"scoped AccessKeyId has {len(key_id)} chars"
    assert issued["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {issued['ScopedPoliciesCount']!r}"
    seen = _sts_as(ctx, issued["Credentials"]).get_caller_identity()["Arn"]
    assert seen == assumed_arn, "the scoped credentials resolve to another identity than the session"

    cases = [
        (
            {"Version": "2012-10-17", "Statement": [dict(statement, Principal="*")]},
            "Has prohibited field Principal",
        ),
        ({"Version": "2012-10-17"}, "Policy has no statements"),
        (
            {"Version": "2012-10-17", "Statement": [dict(statement, Effect="Sometimes")]},
            "Invalid effect: Sometimes",
        ),
    ]
    for document, message in cases:
        got = _refused(lambda d=document: caller.get_scoped_credentials(Policy=json.dumps(d)))
        assert got == ("MalformedPolicyDocument", message, 400), (
            f"scope-down policy {json.dumps(document)!r} gave {got!r}"
        )

    # Each refusal left the session able to scope down again with the valid document.
    again = caller.get_scoped_credentials(Policy=valid)
    assert again["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {again['ScopedPoliciesCount']!r}"
    assert again["Credentials"]["AccessKeyId"] != key_id, "a second issue returned the same access key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
