"""delete-certificate-resource-tag-condition-spares-other-team-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "delete-certificate-resource-tag-condition-spares-other-team-rejected"
GROUP = "authorization"
SERVICES = ["acm", "iam"]

_SESSION = "acm-team-delete"
_POLICY = "acm-delete-own-team"
_NOT_FOUND = "ResourceNotFoundException"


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


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _import_for_team(ctx, acm, team: str) -> str:
    """Import a one-day self-signed P-256 certificate tagged with ``team``; returns its ARN."""
    host = f"{ctx.unique_name(team)}.example.com"
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    arn = acm.import_certificate(
        Certificate=cert.public_bytes(serialization.Encoding.PEM),
        PrivateKey=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": team}],
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_certificate(CertificateArn=arn), _NOT_FOUND))
    return arn


def _team_role(ctx, iam) -> tuple[str, str]:
    """A role that may delete only certificates whose team tag is blue; (name, arn)."""
    name = ctx.unique_name("sim2real-xsvc-acmabac-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "acm:DeleteCertificate",
                "Resource": f"arn:aws:acm:{ctx.region}:{ctx.account}:certificate/*",
                "Condition": {"StringEquals": {"aws:ResourceTag/team": "blue"}},
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY), "NoSuchEntity")
    )
    return name, arn


def _acm_as(ctx, role_arn: str):
    """An ACM client signing as a session of ``role_arn``, retried while the new trust propagates."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    return ctx.client(
        "acm",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _delete_once_allowed(acm, arn: str) -> None:
    """DeleteCertificate as the role, retried while its grant or a tag change propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _gone(acm, arn: str) -> tuple:
    return _refusal(lambda: acm.describe_certificate(CertificateArn=arn))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteCertificate grant conditioned on aws:ResourceTag/team=blue deletes the blue
    certificate, refuses the red one and leaves it ISSUED, then deletes it once it is retagged blue.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/authen-apipermissions.html
    """
    iam = ctx.client("iam")
    admin = ctx.client("acm")
    blue_arn = _import_for_team(ctx, admin, "blue")
    red_arn = _import_for_team(ctx, admin, "red")
    _role_name, role_arn = _team_role(ctx, iam)
    acm = _acm_as(ctx, role_arn)

    # Positive control: the certificate the condition matches is deleted by the role.
    _delete_once_allowed(acm, blue_arn)
    expected_gone = ("ResourceNotFoundException", f"Could not find certificate {blue_arn}.")
    got = _gone(admin, blue_arn)
    assert got == expected_gone, f"the deleted blue certificate should be gone {expected_gone!r}, got {got!r}"

    # The one break: the other team's certificate under the same grant.
    code, message = _refusal(lambda: acm.delete_certificate(CertificateArn=red_arn))
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{_role_name}/{_SESSION} is not authorized "
        f"to perform: acm:DeleteCertificate on resource: {red_arn} because no identity-based policy "
        "allows the acm:DeleteCertificate action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"expected AccessDeniedException {expected!r}, got {code!r} {message!r}"
    )
    status = admin.describe_certificate(CertificateArn=red_arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"the refused delete should leave the red certificate ISSUED, got {status!r}"

    # Restore: retag the red certificate blue; the identical delete now succeeds.
    admin.add_tags_to_certificate(CertificateArn=red_arn, Tags=[{"Key": "team", "Value": "blue"}])
    _delete_once_allowed(acm, red_arn)
    expected_gone = ("ResourceNotFoundException", f"Could not find certificate {red_arn}.")
    got = _gone(admin, red_arn)
    assert got == expected_gone, f"the retagged certificate should be gone {expected_gone!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
