"""get-certificate-outside-the-permissions-boundary-denied."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-certificate-outside-the-permissions-boundary-denied"
GROUP = "permissions"
SERVICES = ["acm-pca", "iam"]

_GRANT = "every-pca-action"
_GET = "acm-pca:GetCertificate"
_NO_CA = "Could not find specified CA"
_SETTLING = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _first_answer(call, *settling: str, tries: int = 10) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` gets once no ``settling`` code comes back.

    The repeats cover a new role or session reaching the service; a success fails the check.
    """
    wait = 1.0
    for n in range(tries):
        try:
            out = call()
        except ClientError as err:
            code, message = err.response["Error"]["Code"], err.response["Error"]["Message"]
            if code not in settling or n == tries - 1:
                return code, message
        else:
            raise AssertionError(f"expected a refusal, the call returned {out!r}")
        time.sleep(wait)
        wait = min(wait * 2, 30.0)
    raise AssertionError("unreachable")


def _doc(actions) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    })


def _session(sts, role_arn: str, name: str) -> tuple[str, dict]:
    """Assume ``role_arn`` as ``name`` once its trust is visible to STS: session ARN and keys."""
    wait = 1.0
    for n in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=name, DurationSeconds=900)
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "AccessDenied" or n == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    c = out["Credentials"]
    return out["AssumedRoleUser"]["Arn"], {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }


def _role(ctx, iam, partition: str, label: str, boundary: str | None) -> tuple[str, str]:
    """A role this account may assume whose inline policy allows every acm-pca action."""
    name = ctx.unique_name(f"sim2real-xsvc-pcab{label}-")[:64]
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    extra = {"PermissionsBoundary": boundary} if boundary else {}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}], **extra,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{name}", (
        f"CreateRole returned an ARN not naming the role: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName=_GRANT, PolicyDocument=_doc("acm-pca:*"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_GRANT), "NoSuchEntity"
    ))
    return name, arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A role whose inline policy allows acm-pca:* but whose permissions boundary allows only
    DescribeCertificateAuthority is refused GetCertificate with AccessDeniedException, while its
    Describe and a twin role without the boundary reach the service's ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    me = sts.get_caller_identity()["Arn"]
    partition = me.split(":")[1]
    assert re.fullmatch(r"aws[\w-]*", partition), f"caller ARN {me!r} names no partition"
    ca_arn = f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    cert_arn = f"{ca_arn}/certificate/{secrets.token_hex(16)}"

    cap_name = ctx.unique_name("sim2real-xsvc-pcacap-")[:128]
    cap_arn = iam.create_policy(
        PolicyName=cap_name, PolicyDocument=_doc(["acm-pca:DescribeCertificateAuthority"]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_policy(PolicyArn=cap_arn), "NoSuchEntity"))
    assert cap_arn == f"arn:{partition}:iam::{ctx.account}:policy/{cap_name}", (
        f"CreatePolicy returned an ARN not naming the policy: {cap_arn!r}"
    )

    capped, capped_arn = _role(ctx, iam, partition, "c", cap_arn)
    _, open_arn = _role(ctx, iam, partition, "o", None)
    read_back = iam.get_role(RoleName=capped)["Role"].get("PermissionsBoundary") or {}
    assert read_back.get("PermissionsBoundaryArn") == cap_arn, (
        f"the capped role reads back boundary {read_back!r}"
    )

    capped_session, capped_keys = _session(sts, capped_arn, "pca-capped")
    _, open_keys = _session(sts, open_arn, "pca-open")
    as_capped = ctx.client("acm-pca", creds=capped_keys)
    as_open = ctx.client("acm-pca", creds=open_keys)

    def get(client):
        return lambda: client.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)

    seen = _first_answer(
        lambda: as_capped.describe_certificate_authority(CertificateAuthorityArn=ca_arn), *_SETTLING
    )
    assert seen == ("ResourceNotFoundException", _NO_CA), (
        f"Describe by the capped role, which its boundary allows, answered {seen!r}"
    )
    twin = _first_answer(get(as_open), *_SETTLING)
    assert twin == ("ResourceNotFoundException", _NO_CA), (
        f"GetCertificate by the role without a boundary answered {twin!r}"
    )
    refused = _first_answer(get(as_capped))
    assert refused == ("AccessDeniedException", (
        f"User: {capped_session} is not authorized to perform: {_GET} on resource: {ca_arn} "
        f"because no permissions boundary allows the {_GET} action"
    )), f"GetCertificate by the capped role answered {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
