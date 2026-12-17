"""csr-certificate-set-active-authenticates-core-device-component-resolution."""
from __future__ import annotations

import base64
import json
import os
import socket
import tempfile
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "csr-certificate-set-active-authenticates-core-device-component-resolution"
GROUP = "device-provisioning"
SERVICES = ["greengrassv2", "iot"]

_VERSION = "1.0.0"
_DNS_BUDGET_S = 600
_PLATFORM = {"attributes": {"os": "linux", "architecture": "amd64"}}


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
    """A fresh P-256 device key and the PEM CSR it signs, as a device generates on board."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


def _spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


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


def _wait_deployable(gg, arn: str) -> str:
    deadline = time.monotonic() + 120
    while True:
        state = gg.describe_component(arn=arn)["status"]["componentState"]
        if state in ("DEPLOYABLE", "FAILED") or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _until_resolvable(ctx, base: str) -> None:
    """Wait until the data endpoint's name resolves: an account's endpoint is published by its
    first DescribeEndpoint and its DNS name can take minutes to appear."""
    parts = urllib.parse.urlsplit(base)
    left = ctx.time_left()
    budget = _DNS_BUDGET_S if left is None else min(_DNS_BUDGET_S, left - 120)
    deadline = time.monotonic() + budget
    while True:
        try:
            socket.getaddrinfo(parts.hostname, parts.port or 443)
            return
        except socket.gaierror as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"{parts.hostname} did not resolve within {budget:.0f}s: {exc}")
        time.sleep(2)


def _resolve(ctx, base: str, cert_pem: str, key, body: dict) -> requests.Response:
    """POST ResolveComponentCandidates to the Greengrass data plane, authenticated by the cert."""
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
        return requests.post(
            f"{base}/greengrass/v2/resolveComponentCandidates",
            json=body,
            cert=(cert_path, key_path),
            verify=ctx.http_verify,
            timeout=30,
        )


def _resolve_once_authorized(ctx, base, cert_pem, key, body) -> requests.Response:
    """Resolution until the new policy attachment takes effect: a 403 retries, bounded."""
    resp = None
    for attempt in range(8):
        resp = _resolve(ctx, base, cert_pem, key, body)
        if resp.status_code != 403:
            return resp
        time.sleep(min(2 ** attempt, 10))
    return resp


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
    """A certificate created from a device CSR with setAsActive is ACTIVE, holds the CSR's key and
    authenticates a core device to the Greengrass data plane, which resolves its component.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/gg-lite-with-tpm-tutorial.html
    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/device-auth.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    core_name = ctx.unique_name("sim2real-xsvc-ggcore-")
    policy_name = ctx.unique_name("sim2real-xsvc-ggcorepol-")
    component = ctx.unique_name("sim2real.xsvc.Resolve")

    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": _VERSION,
        "ComponentDescription": "Prints a line on install.",
        "ComponentPublisher": "Example Corp",
        "Manifests": [
            {"Platform": {"os": "linux"}, "Lifecycle": {"Install": "echo installed"}}
        ],
    }
    made = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )
    component_arn = made["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn),
                             "ResourceNotFoundException"))
    state = _wait_deployable(gg, component_arn)
    assert state == "DEPLOYABLE", f"the component version settled in state {state!r}"

    iot.create_thing(thingName=core_name)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=core_name),
                             "ResourceNotFoundException"))

    key, csr_pem = _device_key_and_csr(core_name)
    created = iot.create_certificate_from_csr(certificateSigningRequest=csr_pem, setAsActive=True)
    cert_id = created["certificateId"]
    cert_arn = created["certificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(iot, cert_id))

    fields = sorted(k for k in created if k != "ResponseMetadata")
    assert fields == ["certificateArn", "certificateId", "certificatePem"], (
        f"CreateCertificateFromCsr returned fields {fields!r}"
    )
    partition = component_arn.split(":")[1]
    expected_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:cert/{cert_id}"
    assert cert_arn == expected_arn, f"certificateArn {cert_arn!r} is not {expected_arn!r}"
    issued = x509.load_pem_x509_certificate(created["certificatePem"].encode())
    assert _spki(issued.public_key()) == _spki(key.public_key()), (
        "the issued certificate does not carry the public key of the submitted CSR"
    )
    described = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]
    assert described["status"] == "ACTIVE", (
        f"a certificate created with setAsActive has status {described['status']!r}"
    )

    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "greengrass:ResolveComponentCandidates", "Resource": "*"}
        ],
    }
    iot.create_policy(policyName=policy_name, policyDocument=json.dumps(document),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy_name),
                             "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy_name, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy_name, target=cert_arn),
                             "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=core_name, principal=cert_arn)
    ctx.on_cleanup(_teardown(
        lambda: iot.detach_thing_principal(thingName=core_name, principal=cert_arn),
        "ResourceNotFoundException"))

    # The Greengrass data plane is also served on the account's IoT data endpoint, port 8443.
    base = ctx.endpoint_url(
        iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], aws_port=8443
    )
    _until_resolvable(ctx, base)
    request = {
        "platform": _PLATFORM,
        "componentCandidates": [
            {
                "componentName": component,
                "componentVersion": _VERSION,
                "versionRequirements": {"deployment": f"={_VERSION}"},
            }
        ],
    }
    resp = _resolve_once_authorized(ctx, base, created["certificatePem"], key, request)
    assert resp.status_code == 200, (
        f"resolution with the active certificate answered {resp.status_code}: {resp.text[:400]!r}"
    )
    resolved = resp.json()["resolvedComponentVersions"]
    assert [(r["componentName"], r["componentVersion"]) for r in resolved] == [
        (component, _VERSION)
    ], f"resolution returned {resolved!r}"
    assert resolved[0]["arn"] == component_arn, (
        f"resolved arn {resolved[0]['arn']!r} is not the created version {component_arn!r}"
    )
    served = json.loads(base64.b64decode(resolved[0]["recipe"]))
    assert served["ComponentName"] == component and served["ComponentVersion"] == _VERSION, (
        f"the resolved recipe names {served.get('ComponentName')!r} {served.get('ComponentVersion')!r}"
    )
    assert served["Manifests"][0]["Lifecycle"] == {"Install": "echo installed"}, (
        f"the resolved recipe lifecycle is {served['Manifests'][0].get('Lifecycle')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
