"""role-trust-source-arn-condition-denies-credentials-through-another-role-alias."""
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

CHECK = "role-trust-source-arn-condition-denies-credentials-through-another-role-alias"
GROUP = "token-exchange"
SERVICES = ["iam", "iot", "sts"]

_PROPAGATION_BUDGET_S = 330



def _trust(account: str, alias_arns: list) -> dict:
    """Trust for the credentials provider, limited to the named role aliases of this account."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "credentials.iot.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": account},
                    "ArnLike": {"aws:SourceArn": alias_arns},
                },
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


def _role(ctx, iam, name: str, trust: dict) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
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


def _until(ctx, url, thing, cert_pem, key, done, streak: int = 1) -> tuple[int, str]:
    """Fetch until ``streak`` outcomes in a row satisfy ``done``; the credentials provider's
    hosts learn a new alias or trust policy at different moments, so answers differ until then."""
    left = ctx.time_left()
    budget = _PROPAGATION_BUDGET_S if left is None else min(_PROPAGATION_BUDGET_S, left - 60)
    deadline = time.monotonic() + budget
    delay, held = 2.0, 0
    while True:
        got = _assumed_role(ctx, url, thing, cert_pem, key)
        held = held + 1 if done(got) else 0
        if held >= streak or time.monotonic() > deadline:
            return got
        if held:
            time.sleep(2.0)
        else:
            time.sleep(delay)
            delay = min(delay * 2, 20.0)


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Two role aliases naming one role both vend it while the trust's aws:SourceArn condition
    lists both; dropping one from the condition refuses it while the other still vends the role,
    and adding it back lets it through again.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/cross-service-confused-deputy-prevention.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    sts = ctx.client("sts")

    role = ctx.unique_name("sim2real-xsvc-tes-scoped-")
    alias_ok = ctx.unique_name("sim2real-xsvc-tesalias-ok-")
    alias_other = ctx.unique_name("sim2real-xsvc-tesalias-other-")
    thing = ctx.unique_name("sim2real-xsvc-tesdev-")
    policy_name = ctx.unique_name("sim2real-xsvc-tespol-")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:rolealias/"
    arn_ok, arn_other = prefix + alias_ok, prefix + alias_other
    role_arn = _role(ctx, iam, role, _trust(ctx.account, [arn_ok, arn_other]))

    for alias in (alias_ok, alias_other):
        for attempt in range(8):
            try:
                iot.create_role_alias(roleAlias=alias, roleArn=role_arn,
                                      credentialDurationSeconds=900,
                                      tags=[{"Key": "sim2real", "Value": CHECK}])
                break
            except ClientError as exc:
                # A role created moments ago may not be visible to IoT yet.
                if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_teardown(lambda a=alias: iot.delete_role_alias(roleAlias=a),
                                 "ResourceNotFoundException"))
    for alias in (alias_ok, alias_other):
        named = iot.describe_role_alias(roleAlias=alias)["roleAliasDescription"]["roleArn"]
        assert named == role_arn, f"role alias {alias!r} names {named!r}, not the created role"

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
            {
                "Effect": "Allow",
                "Action": "iot:AssumeRoleWithCertificate",
                "Resource": [arn_ok, arn_other],
            }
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

    host = ctx.endpoint_url(
        iot.describe_endpoint(endpointType="iot:CredentialProvider")["endpointAddress"]
    )
    url_ok = f"{host}/role-aliases/{alias_ok}/credentials"
    url_other = f"{host}/role-aliases/{alias_other}/credentials"
    want = (200, f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{cert_id}")

    # Both aliases serve the role repeatedly first, so a later refusal is not an alias or role
    # that has not reached the credentials provider yet.
    for label, url in (("first", url_ok), ("second", url_other)):
        served = _until(ctx, url, thing, cert_pem, key, lambda got: got == want, streak=3)
        assert served == want, f"the {label} alias the trust names resolved to {served!r}"

    iam.update_assume_role_policy(
        RoleName=role, PolicyDocument=json.dumps(_trust(ctx.account, [arn_ok]))
    )
    # The refusal must hold on consecutive fetches: a 200 or a 404 in between restarts it.
    refused = _until(ctx, url_other, thing, cert_pem, key, lambda got: got[0] == 400, streak=3)
    assert refused[0] == 400, f"the alias dropped from the trust condition got {refused!r}"
    denial = json.loads(refused[1])
    expected = "Unable to assume the role, or the role to assume does not exist"
    assert sorted(denial) == ["message", "traceId"] and denial["message"] == expected, (
        f"the denial body is {denial!r}"
    )
    control = _until(ctx, url_ok, thing, cert_pem, key, lambda got: got == want)
    assert control == want, (
        f"the alias still in the trust condition resolved to {control!r} beside the denial"
    )

    iam.update_assume_role_policy(
        RoleName=role, PolicyDocument=json.dumps(_trust(ctx.account, [arn_ok, arn_other]))
    )
    admitted = _until(ctx, url_other, thing, cert_pem, key, lambda got: got == want)
    assert admitted == want, (
        f"after adding the second alias back to the trust condition it resolved to {admitted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
