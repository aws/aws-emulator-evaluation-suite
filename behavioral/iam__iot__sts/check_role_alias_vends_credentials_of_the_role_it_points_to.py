"""role-alias-vends-credentials-of-the-role-it-points-to."""
from __future__ import annotations

import json
import os
import tempfile
import time

import requests
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "role-alias-vends-credentials-of-the-role-it-points-to"
GROUP = "token-exchange"
SERVICES = ["iam", "iot", "sts"]

_PROPAGATION_BUDGET_S = 330

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "credentials.iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _client_error(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _device_key_and_csr(common_name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


def _delete_certificate(iot, cert_id: str) -> None:
    """Deactivate then delete; a detach that has not settled yet answers DeleteConflictException."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    for attempt in range(8):
        try:
            iot.delete_certificate(certificateId=cert_id, forceDelete=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "DeleteConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _role(ctx, iam, name: str) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _fetch(url: str, thing: str, cert_pem: str, key, verify) -> requests.Response:
    """GET the credentials provider for a role alias, authenticated by the device certificate."""
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with tempfile.TemporaryDirectory() as scratch:
        cert_path = os.path.join(scratch, "device.pem.crt")
        key_path = os.path.join(scratch, "device.private.key")
        with open(cert_path, "w") as fh:
            fh.write(cert_pem)
        with open(key_path, "wb") as fh:
            fh.write(key_pem)
        os.chmod(key_path, 0o600)
        return requests.get(url, headers={"x-amzn-iot-thingname": thing},
                            cert=(cert_path, key_path), verify=verify, timeout=30)


def _assumed_role(ctx, url, thing, cert_pem, key) -> tuple[int, str]:
    """(status, caller ARN) for credentials fetched once; a non-200 is (status, body)."""
    resp = _fetch(url, thing, cert_pem, key, ctx.http_verify)
    if resp.status_code != 200:
        return resp.status_code, resp.text
    creds = resp.json()["credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["accessKeyId"],
        "aws_secret_access_key": creds["secretAccessKey"],
        "aws_session_token": creds["sessionToken"],
    })
    return 200, sts.get_caller_identity()["Arn"]


def _until_assumed(ctx, url, thing, cert_pem, key, want: str) -> tuple[int, str]:
    """Fetch until the caller is ``want``; a new or repointed alias reaches the credentials
    provider only after a delay, answering 404 or 400 until then."""
    left = ctx.time_left()
    budget = _PROPAGATION_BUDGET_S if left is None else min(_PROPAGATION_BUDGET_S, left - 60)
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        got = _assumed_role(ctx, url, thing, cert_pem, key)
        if got == (200, want) or time.monotonic() > deadline:
            return got
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A role alias, absent until created, points at an IAM role: the credentials provider vends
    that role, as a session named for the certificate, and repointing the alias switches the role.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")

    role_a = ctx.unique_name("sim2real-xsvc-tes-a-")
    role_b = ctx.unique_name("sim2real-xsvc-tes-b-")
    alias = ctx.unique_name("sim2real-xsvc-tesalias-")
    thing = ctx.unique_name("sim2real-xsvc-tesdev-")
    policy_name = ctx.unique_name("sim2real-xsvc-tespol-")

    arn_a = _role(ctx, iam, role_a)
    arn_b = _role(ctx, iam, role_b)
    partition = arn_a.split(":")[1]

    code, message = _client_error(lambda: iot.describe_role_alias(roleAlias=alias))
    assert code == "ResourceNotFoundException", (
        f"describing the not-yet-created role alias gave code {code!r}"
    )
    assert message.startswith("Role alias ") and message.endswith(" not found"), (
        f"describing the not-yet-created role alias gave message {message!r}"
    )

    created = None
    for attempt in range(8):
        try:
            created = iot.create_role_alias(roleAlias=alias, roleArn=arn_a,
                                            credentialDurationSeconds=900,
                                            tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A role created moments ago may not be visible to IoT yet.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: iot.delete_role_alias(roleAlias=alias),
                             "ResourceNotFoundException"))
    alias_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:rolealias/{alias}"
    assert created["roleAliasArn"] == alias_arn, f"roleAliasArn is {created['roleAliasArn']!r}"
    desc = iot.describe_role_alias(roleAlias=alias)["roleAliasDescription"]
    assert (desc["roleArn"], desc["credentialDurationSeconds"]) == (arn_a, 900), (
        f"the role alias reads back as {desc!r}"
    )

    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing),
                             "ResourceNotFoundException"))
    key, csr_pem = _device_key_and_csr(thing)
    made = iot.create_certificate_from_csr(certificateSigningRequest=csr_pem, setAsActive=True)
    cert_id, cert_arn, cert_pem = made["certificateId"], made["certificateArn"], made["certificatePem"]
    ctx.on_cleanup(lambda: _delete_certificate(iot, cert_id))
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:AssumeRoleWithCertificate", "Resource": alias_arn}
        ],
    }
    iot.create_policy(policyName=policy_name, policyDocument=json.dumps(document),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy_name),
                             "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy_name, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy_name, target=cert_arn),
                             "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(_teardown(
        lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
        "ResourceNotFoundException"))

    host = iot.describe_endpoint(endpointType="iot:CredentialProvider")["endpointAddress"]
    url = f"{ctx.endpoint_url(host)}/role-aliases/{alias}/credentials"

    want_a = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_a}/{cert_id}"
    first = _until_assumed(ctx, url, thing, cert_pem, key, want_a)
    assert first == (200, want_a), f"credentials for the alias resolved to {first!r}"

    iot.update_role_alias(roleAlias=alias, roleArn=arn_b)
    desc = iot.describe_role_alias(roleAlias=alias)["roleAliasDescription"]
    assert desc["roleArn"] == arn_b, f"after UpdateRoleAlias the alias names {desc['roleArn']!r}"
    want_b = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_b}/{cert_id}"
    second = _until_assumed(ctx, url, thing, cert_pem, key, want_b)
    assert second == (200, want_b), f"after repointing, credentials resolved to {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
