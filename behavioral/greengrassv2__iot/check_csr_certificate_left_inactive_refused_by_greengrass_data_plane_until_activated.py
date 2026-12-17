"""csr-certificate-left-inactive-refused-by-greengrass-data-plane-until-activated."""
from __future__ import annotations

import json
import os
import socket
import ssl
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

CHECK = "csr-certificate-left-inactive-refused-by-greengrass-data-plane-until-activated"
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
    """Resolution until the new attachments take effect: a 403 retries, bounded."""
    resp = None
    for attempt in range(8):
        resp = _resolve(ctx, base, cert_pem, key, body)
        if resp.status_code != 403:
            return resp
        time.sleep(min(2 ** attempt, 10))
    return resp


def _causes(exc: BaseException) -> list:
    """``exc`` and every exception it was raised from or during."""
    seen = []
    while exc is not None and exc not in seen:
        seen.append(exc)
        exc = exc.__cause__ or exc.__context__
    return seen


def _outcome(ctx, base, cert_pem, key, body):
    """(status, body text) of one resolution, or ("transport", kind) when no HTTP answer came:
    kind is "handshake" only for a TLS-layer failure or a reset of the connected socket."""
    try:
        resp = _resolve(ctx, base, cert_pem, key, body)
    except requests.exceptions.ConnectionError as exc:
        chain = _causes(exc)
        unreached = (socket.gaierror, requests.exceptions.ProxyError,
                     requests.exceptions.ConnectTimeout)
        refused = (ssl.SSLError, ConnectionResetError, BrokenPipeError)
        if not any(isinstance(c, unreached) for c in chain) and any(
            isinstance(c, refused) for c in chain
        ):
            return "transport", "handshake"
        return "transport", type(chain[-1]).__name__
    return resp.status_code, resp.text


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A certificate created from a CSR without setAsActive is INACTIVE and the Greengrass data
    plane refuses it, while an active twin on the same thing resolves; activating it admits it.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/gg-lite-with-tpm-tutorial.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/fleet-provision-api.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    core_name = ctx.unique_name("sim2real-xsvc-ggcore-")
    policy_name = ctx.unique_name("sim2real-xsvc-ggcorepol-")
    component = ctx.unique_name("sim2real.xsvc.Inactive")

    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": _VERSION,
        "ComponentDescription": "Writes nothing; resolved only.",
        "ComponentPublisher": "Example Corp",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "true"}}],
    }
    component_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn),
                             "ResourceNotFoundException"))
    state = _wait_deployable(gg, component_arn)
    assert state == "DEPLOYABLE", f"the component version settled in state {state!r}"

    iot.create_thing(thingName=core_name)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=core_name),
                             "ResourceNotFoundException"))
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

    certs = {}
    for label, active in (("twin", True), ("held", False)):
        key, csr_pem = _device_key_and_csr(core_name)
        made = iot.create_certificate_from_csr(certificateSigningRequest=csr_pem,
                                               setAsActive=active)
        cert_id, cert_arn = made["certificateId"], made["certificateArn"]
        ctx.on_cleanup(lambda cid=cert_id: _delete_certificate(iot, cid))
        iot.attach_policy(policyName=policy_name, target=cert_arn)
        ctx.on_cleanup(_teardown(
            lambda arn=cert_arn: iot.detach_policy(policyName=policy_name, target=arn),
            "ResourceNotFoundException"))
        iot.attach_thing_principal(thingName=core_name, principal=cert_arn)
        ctx.on_cleanup(_teardown(
            lambda arn=cert_arn: iot.detach_thing_principal(thingName=core_name, principal=arn),
            "ResourceNotFoundException"))
        certs[label] = (cert_id, made["certificatePem"], key)

    held_id, held_pem, held_key = certs["held"]
    status = iot.describe_certificate(certificateId=held_id)["certificateDescription"]["status"]
    assert status == "INACTIVE", f"a certificate created without setAsActive has status {status!r}"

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
    _, twin_pem, twin_key = certs["twin"]
    control = _resolve_once_authorized(ctx, base, twin_pem, twin_key, request)
    assert control.status_code == 200, (
        f"the active twin certificate answered {control.status_code}: {control.text[:400]!r}"
    )
    names = [r["componentName"] for r in control.json()["resolvedComponentVersions"]]
    assert names == [component], f"the active twin resolved {names!r}"

    refused = _outcome(ctx, base, held_pem, held_key, request)
    assert refused == ("transport", "handshake"), (
        f"the inactive certificate was answered instead of refused at the handshake: {refused!r}"
    )

    iot.update_certificate(certificateId=held_id, newStatus="ACTIVE")
    status = iot.describe_certificate(certificateId=held_id)["certificateDescription"]["status"]
    assert status == "ACTIVE", f"after UpdateCertificate ACTIVE the status is {status!r}"
    admitted = _resolve_once_authorized(ctx, base, held_pem, held_key, request)
    assert admitted.status_code == 200, (
        f"the activated certificate answered {admitted.status_code}: {admitted.text[:400]!r}"
    )
    names = [r["componentName"] for r in admitted.json()["resolvedComponentVersions"]]
    assert names == [component], f"the activated certificate resolved {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
