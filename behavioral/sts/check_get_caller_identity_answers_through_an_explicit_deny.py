"""get-caller-identity-answers-through-an-explicit-deny."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-caller-identity-answers-through-an-explicit-deny"
GROUP = "authorization"
SERVICES = ["sts"]

_SESSION = "deny-probe"


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assume(sts, role_arn):
    """AssumeRole, retried while the new role's trust is still propagating."""
    last = None
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION, DurationSeconds=900)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"the new role never became assumable: {last}")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetCallerIdentity needs no permission: a role whose only policy explicitly denies
    sts:GetCallerIdentity still learns its own identity, while the same deny refuses a sibling action.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-gcideny-")[:64]

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": ["sts:GetCallerIdentity", "sts:GetAccessKeyInfo"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="deny-identity", PolicyDocument=json.dumps(deny))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="deny-identity"), "NoSuchEntity"
    ))

    stored = iam.get_role_policy(RoleName=role, PolicyName="deny-identity")["PolicyDocument"]
    stored = json.loads(stored) if isinstance(stored, str) else stored
    assert stored["Statement"][0]["Effect"] == "Deny", f"stored role policy reads {stored!r}"
    assert "sts:GetCallerIdentity" in stored["Statement"][0]["Action"], f"stored policy {stored!r}"

    session = _assume(sts, created["Arn"])
    keys = session["Credentials"]
    as_role = ctx.client("sts", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    assert session["AssumedRoleUser"]["Arn"] == session_arn, (
        f"AssumeRole reported session ARN shape {session['AssumedRoleUser']['Arn'].split('/')[0]!r}"
    )

    # The deny is attached before the session is minted; a success means it has not reached STS yet.
    refused = None
    for attempt in range(10):
        try:
            as_role.get_access_key_info(AccessKeyId=keys["AccessKeyId"])
        except ClientError as exc:
            refused = exc.response["Error"]
            break
        time.sleep(min(2 * (attempt + 1), 10))
    assert refused is not None, "GetAccessKeyInfo was never refused under the explicit deny"
    assert refused["Code"] == "AccessDenied", (
        f"the sibling action denied by the same statement answered code {refused['Code']!r}"
    )
    # The sentence before the per-request authorization-details pointer states the refusal.
    stated = refused.get("Message", "").split(". Go to ", 1)[0]
    assert stated.startswith("User: ") and stated.endswith(
        " is not authorized to perform: sts:GetAccessKeyInfo"
        " with an explicit deny in an identity-based policy"
    ), f"the AccessDenied message does not state the explicit deny ({len(stated)} chars)"

    me = as_role.get_caller_identity()
    assert me["Account"] == ctx.account, "GetCallerIdentity named a different account"
    assert me["Arn"] == session_arn, (
        f"GetCallerIdentity Arn did not name the denied role session (role part "
        f"{me['Arn'].split('/')[1:2]!r}, session part {me['Arn'].split('/')[-1]!r})"
    )
    assert me["UserId"] == f"{created['RoleId']}:{_SESSION}", (
        f"UserId was not the role id joined to the session name: session part "
        f"{me['UserId'].split(':')[-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
