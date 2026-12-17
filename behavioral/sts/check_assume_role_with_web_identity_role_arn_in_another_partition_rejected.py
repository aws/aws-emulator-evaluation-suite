"""assume-role-with-web-identity-role-arn-in-another-partition-rejected."""
from __future__ import annotations

import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-role-arn-in-another-partition-rejected"
GROUP = "web-identity-federation"
SERVICES = ["sts"]

_ISSUER = "cognito-identity.amazonaws.com"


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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _assume(sts_anon, **kwargs) -> dict:
    """AssumeRoleWithWebIdentity, retried only while the new role's trust is not yet visible."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sts_anon.assume_role_with_web_identity(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role ARN naming a partition other than the endpoint's is refused, though the same role in
    the endpoint's own partition is assumed with the same token before and after.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts_anon = ctx.client("sts", config=Config(signature_version=UNSIGNED))

    provider = ctx.unique_name("sim2real-xpart-dev-")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xpart_pool_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: ci.delete_identity_pool(IdentityPoolId=p),
                             "ResourceNotFoundException"))

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringEquals": {f"{_ISSUER}:aud": pool_id}},
        }],
    })
    role_name = ctx.unique_name("sim2real-xpart-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    token = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("user-")},
    )["Token"]

    # Positive control: the role as IAM named it is assumed with this token.
    before = _assume(sts_anon, RoleArn=role_arn, RoleSessionName=ctx.unique_name("ctl-")[:64],
                     WebIdentityToken=token)
    assert before["AssumedRoleUser"]["Arn"].split(":")[1] == role_arn.split(":")[1], (
        f"the control session should share the role's partition, got "
        f"{before['AssumedRoleUser']['Arn']!r}"
    )

    # Break exactly one thing: the partition label of the same account and role name.
    own = role_arn.split(":")[1]
    foreign = "aws-us-gov" if own == "aws" else "aws"
    foreign_arn = f"arn:{foreign}:iam::{ctx.account}:role/{role_name}"
    got = _refusal(lambda: sts_anon.assume_role_with_web_identity(
        RoleArn=foreign_arn, RoleSessionName=ctx.unique_name("xp-")[:64], WebIdentityToken=token))
    expected = ("AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity")
    assert got == expected, (
        f"a role ARN in partition {foreign!r} should be refused as {expected!r}, got {got!r}"
    )

    # The identical request naming the role's own partition still succeeds afterwards.
    after = _assume(sts_anon, RoleArn=role_arn, RoleSessionName=ctx.unique_name("ctl-")[:64],
                    WebIdentityToken=token)
    assert after["AssumedRoleUser"]["Arn"].startswith(f"arn:{own}:sts::{ctx.account}:assumed-role/"), (
        f"the own-partition request should still vend a session, got {after['AssumedRoleUser']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
