"""issue-certificate-outside-the-session-policy-denied."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "issue-certificate-outside-the-session-policy-denied"
GROUP = "permissions"
SERVICES = ["acm-pca", "iam", "sts"]

_ROLE_GRANT = "pca-all-actions"
_ISSUE = "acm-pca:IssueCertificate"
_CA_ABSENT = "Could not find specified CA"
_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found: str):
    """Undo one create; any error but the named not-found codes propagates to the runner."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _answer(call, *propagating: str, rounds: int = 10) -> tuple[str, str]:
    """Error ``(code, message)`` of ``call`` after any ``propagating`` code stops; success fails."""
    nap = 1.0
    for i in range(rounds):
        try:
            got = call()
        except ClientError as err:
            pair = (err.response["Error"]["Code"], err.response["Error"]["Message"])
            if pair[0] not in propagating or i == rounds - 1:
                return pair
        else:
            raise AssertionError(f"the request should have been refused; it returned {got!r}")
        time.sleep(nap)
        nap = min(nap * 2, 30.0)
    raise AssertionError("unreachable")


def _request_pem(name: str) -> bytes:
    """A certificate signing request for ``name`` signed by a new P-256 key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    ).sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def _keys(sts, role_arn: str, session: str, session_policy: str | None) -> tuple[str, dict]:
    """Session ARN and keys for ``role_arn``, optionally narrowed by ``session_policy``."""
    extra = {"Policy": session_policy} if session_policy else {}
    nap = 1.0
    for i in range(10):
        try:
            out = sts.assume_role(
                RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900, **extra
            )
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "AccessDenied" or i == 9:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 16.0)
    cred = out["Credentials"]
    return out["AssumedRoleUser"]["Arn"], {
        "aws_access_key_id": cred["AccessKeyId"],
        "aws_secret_access_key": cred["SecretAccessKey"],
        "aws_session_token": cred["SessionToken"],
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A session of a role allowed acm-pca:* whose AssumeRole session policy allows only
    DescribeCertificateAuthority is refused IssueCertificate with AccessDeniedException; a session
    of the same role without that policy reaches the service's ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    who = sts.get_caller_identity()["Arn"]
    partition = who.split(":")[1]
    assert re.fullmatch(r"aws[\w-]*", partition), f"caller ARN {who!r} names no partition"
    ca_arn = f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"

    role = ctx.unique_name("sim2real-xsvc-pcasess-")[:64]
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
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN not naming the role: {role_arn!r}"
    )
    grant = {"Effect": "Allow", "Action": "acm-pca:*", "Resource": "*"}
    iam.put_role_policy(
        RoleName=role, PolicyName=_ROLE_GRANT,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [grant]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_ROLE_GRANT), "NoSuchEntity"
    ))

    narrow = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "acm-pca:DescribeCertificateAuthority", "Resource": "*",
    }]})
    narrow_arn, narrow_keys = _keys(sts, role_arn, "pca-narrow", narrow)
    _, full_keys = _keys(sts, role_arn, "pca-full", None)
    assert narrow_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/pca-narrow", (
        f"AssumeRole returned a session ARN of unexpected form: {narrow_arn!r}"
    )
    as_narrow = ctx.client("acm-pca", creds=narrow_keys)
    as_full = ctx.client("acm-pca", creds=full_keys)

    csr = _request_pem(f"{role.lower()}.example.com")

    def issue(client):
        return lambda: client.issue_certificate(
            CertificateAuthorityArn=ca_arn, Csr=csr, SigningAlgorithm="SHA256WITHECDSA",
            Validity={"Type": "DAYS", "Value": 1},
        )

    allowed = _answer(
        lambda: as_narrow.describe_certificate_authority(CertificateAuthorityArn=ca_arn),
        *_PROPAGATING,
    )
    assert allowed == ("ResourceNotFoundException", _CA_ABSENT), (
        f"Describe, which the session policy allows, answered {allowed!r}"
    )
    full = _answer(issue(as_full), *_PROPAGATING)
    assert full == ("ResourceNotFoundException", _CA_ABSENT), (
        f"IssueCertificate from the session without a session policy answered {full!r}"
    )
    refused = _answer(issue(as_narrow))
    assert refused == ("AccessDeniedException", (
        f"User: {narrow_arn} is not authorized to perform: {_ISSUE} on resource: {ca_arn} "
        f"because no session policy allows the {_ISSUE} action"
    )), f"IssueCertificate from the narrowed session answered {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
