"""delete-resource-policy-secret-id-of-2048-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-secret-id-of-2048-characters-rejected"
GROUP = "secret-id-size"
SERVICES = ["secretsmanager"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _forget(sm, secret_id: str):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicy refuses a SecretId of 2048 or 2049 characters as over the size limit,
    while a 513-character one reaches name validation and the secret's own ARN detaches its policy.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-policyid-")
    arn = sm.create_secret(
        Name=name, SecretString="guarded", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ARN"]
    ctx.on_cleanup(_forget(sm, arn))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "secretsmanager:GetSecretValue",
            "Resource": "*",
        }],
    }
    sm.put_resource_policy(SecretId=arn, ResourcePolicy=json.dumps(policy))
    attached = sm.get_resource_policy(SecretId=arn)
    assert "ResourcePolicy" in attached, "the policy put on the secret is not readable back"

    oversize = ("InvalidParameterException", "SecretId exceeds size limit.")
    for length in (2048, 2049):
        got = _refusal(lambda n=length: sm.delete_resource_policy(SecretId="z" * n))
        assert got == oversize, f"a {length}-character SecretId gave {got!r}, expected {oversize!r}"

    # A shorter over-long id clears the size check and fails the 512-character name rule instead.
    got = _refusal(lambda: sm.delete_resource_policy(SecretId="z" * 513))
    want = (
        "ValidationException",
        "Invalid name. Must be a valid name containing alphanumeric characters, "
        "or any of the following: -/_+=.@!",
    )
    assert got == want, f"a 513-character SecretId gave {got!r}, expected {want!r}"

    still = sm.get_resource_policy(SecretId=arn)
    assert json.loads(still["ResourcePolicy"]) == json.loads(attached["ResourcePolicy"]), (
        "the refused deletes changed the secret's policy"
    )

    removed = sm.delete_resource_policy(SecretId=arn)
    assert removed["Name"] == name, f"DeleteResourcePolicy named {removed['Name']!r}, expected {name!r}"
    after = sm.get_resource_policy(SecretId=arn)
    assert "ResourcePolicy" not in after, "the policy is still attached after DeleteResourcePolicy"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
