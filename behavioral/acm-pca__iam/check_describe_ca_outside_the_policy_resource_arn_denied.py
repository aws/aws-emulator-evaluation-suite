"""describe-ca-outside-the-policy-resource-arn-denied."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-ca-outside-the-policy-resource-arn-denied"
GROUP = "permissions"
SERVICES = ["acm-pca", "iam"]

_INLINE = "describe-named-ca"
_ACTION = "acm-pca:DescribeCertificateAuthority"
_MISSING_CA = "Could not find specified CA"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _settles(call, *interim: str, attempts: int = 10) -> tuple[str, str]:
    """Repeat ``call`` while IAM still answers one of ``interim``; ``(code, message)`` once not.

    A success fails the check; the retry covers only the propagation of a policy change.
    """
    pause = 1.0
    for attempt in range(attempts):
        try:
            answer = call()
        except ClientError as err:
            code, message = err.response["Error"]["Code"], err.response["Error"]["Message"]
            if code not in interim or attempt == attempts - 1:
                return code, message
        else:
            raise AssertionError(f"the call was meant to be refused but answered {answer!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _scoped_policy(*ca_arns: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": list(ca_arns)}],
    })


def _assume(sts, role_arn: str, session: str) -> tuple[str, dict]:
    """The session ARN and client credentials of ``role_arn``, once the new trust is honoured."""
    pause = 1.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    keys = got["Credentials"]
    return got["AssumedRoleUser"]["Arn"], {
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed DescribeCertificateAuthority on one CA ARN reaches the service's
    ResourceNotFoundException for that ARN, while the same call naming any other CA ARN in the
    account is refused with AccessDeniedException before the service looks the CA up.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/api-permissions.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    me = sts.get_caller_identity()["Arn"]
    partition = me.split(":")[1]
    assert re.fullmatch(r"aws[\w-]*", partition), f"caller ARN {me!r} names no partition"
    prefix = f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/"
    granted, other = f"{prefix}{uuid.uuid4()}", f"{prefix}{uuid.uuid4()}"

    role = ctx.unique_name("sim2real-xsvc-pcascope-")[:64]
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_INLINE, PolicyDocument=_scoped_policy(granted))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_INLINE), "NoSuchEntity"
    ))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN not naming the role: {role_arn!r}"
    )

    session_arn, creds = _assume(sts, role_arn, "pca-scope")
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/pca-scope", (
        f"AssumeRole returned a session ARN of unexpected form: {session_arn!r}"
    )
    as_role = ctx.client("acm-pca", creds=creds)

    def describe(arn):
        return lambda: as_role.describe_certificate_authority(CertificateAuthorityArn=arn)

    got = _settles(describe(granted), "AccessDeniedException", "UnrecognizedClientException")
    assert got == ("ResourceNotFoundException", _MISSING_CA), (
        f"Describe of the ARN the policy names answered {got!r}"
    )

    denied = _settles(describe(other))
    assert denied == ("AccessDeniedException", (
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {other} "
        f"because no identity-based policy allows the {_ACTION} action"
    )), f"Describe of an ARN the policy does not name answered {denied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
