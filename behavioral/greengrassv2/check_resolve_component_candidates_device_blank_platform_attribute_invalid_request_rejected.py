"""resolve-component-candidates-device-blank-platform-attribute-invalid-request-rejected."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import ssl
import tempfile
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolve-component-candidates-device-blank-platform-attribute-invalid-request-rejected"
GROUP = "validation"
SERVICES = ["greengrassv2"]

_GONE = "ResourceNotFoundException"
# DNS for a newly issued data endpoint can lag by minutes.
_DNS_BUDGET_S = 900


def _undo(action, *missing: str):
    """A cleanup that runs ``action`` and tolerates only the named not-found codes."""

    def cleanup() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _device_address(ctx, iot) -> tuple[str, int]:
    """Host and port of the account's ATS data endpoint for certificate-authenticated calls."""
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    parts = urllib.parse.urlsplit(ctx.endpoint_url(host, aws_port=8443))
    address = (parts.hostname, parts.port or 443)
    give_up = time.monotonic() + _DNS_BUDGET_S
    while True:
        try:
            socket.getaddrinfo(*address)
            return address
        except socket.gaierror as exc:
            if time.monotonic() > give_up:
                raise AssertionError(
                    f"the data endpoint had no DNS answer after {_DNS_BUDGET_S}s: {exc}"
                ) from exc
            time.sleep(2)


def _revoke(iot, certificate_id: str) -> None:
    """Deactivate, then force-delete, backing off while a principal detach is still applying."""
    iot.update_certificate(certificateId=certificate_id, newStatus="INACTIVE")
    for attempt in range(6):
        try:
            iot.delete_certificate(certificateId=certificate_id, forceDelete=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == _GONE:
                return
            if code != "DeleteConflictException" or attempt == 5:
                raise
            time.sleep(2**attempt)


def _device_identity(ctx, iot, folder: str) -> ssl.SSLContext:
    """Register a thing with its own active certificate whose policy allows candidate resolution."""
    policy = ctx.unique_name("sim2real-ggblank-pol-")
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "greengrass:ResolveComponentCandidates", "Resource": "*"}
        ],
    }
    iot.create_policy(policyName=policy, policyDocument=json.dumps(allow))
    ctx.on_cleanup(_undo(lambda: iot.delete_policy(policyName=policy), _GONE))
    thing = ctx.unique_name("sim2real-ggblank-core-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_undo(lambda: iot.delete_thing(thingName=thing), _GONE))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=cert["certificateId"]: _revoke(iot, cid))
    principal = cert["certificateArn"]
    iot.attach_policy(policyName=policy, target=principal)
    ctx.on_cleanup(_undo(lambda: iot.detach_policy(policyName=policy, target=principal), _GONE))
    iot.attach_thing_principal(thingName=thing, principal=principal)
    ctx.on_cleanup(
        _undo(lambda: iot.detach_thing_principal(thingName=thing, principal=principal), _GONE)
    )
    pem_path = os.path.join(folder, "device.pem.crt")
    key_path = os.path.join(folder, "device.private.key")
    with open(pem_path, "w", encoding="utf-8") as sink:
        sink.write(cert["certificatePem"])
    with open(key_path, "w", encoding="utf-8") as sink:
        sink.write(cert["keyPair"]["PrivateKey"])
    os.chmod(key_path, 0o600)
    tls = _ssl_context(ctx.http_verify)
    tls.load_cert_chain(pem_path, key_path)
    return tls


def _deployable_component(ctx, gg, name: str) -> str:
    """Create version 1.0.0 of a Linux component and return its ARN once it is DEPLOYABLE."""
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": "1.0.0",
        "ComponentDescription": "platform attribute validation target",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {}}],
    }
    arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_undo(lambda: gg.delete_component(arn=arn), _GONE))
    want = f"arn:aws:greengrass:{ctx.region}:{ctx.account}:components:{name}:versions:1.0.0"
    assert arn == want, "the new version's ARN is not components:<name>:versions:1.0.0 here"
    stop = time.monotonic() + 120
    while True:
        state = gg.describe_component(arn=arn)["status"]["componentState"]
        if state in ("DEPLOYABLE", "FAILED") or time.monotonic() > stop:
            break
        time.sleep(2)
    assert state == "DEPLOYABLE", f"the component version settled in {state!r}, not DEPLOYABLE"
    return arn


class _Core:
    """Posts ResolveComponentCandidates requests over mutual TLS as the registered device."""

    def __init__(self, address: tuple[str, int], tls: ssl.SSLContext):
        self.address = address
        self.tls = tls

    def post(self, attributes: dict, name: str):
        """(HTTP status, error type or None, decoded body) for a one-candidate request."""
        request = {
            "platform": {"attributes": attributes},
            "componentCandidates": [
                {
                    "componentName": name,
                    "componentVersion": "1.0.0",
                    "versionRequirements": {"pin": ">=1.0.0"},
                }
            ],
        }
        link = http.client.HTTPSConnection(*self.address, context=self.tls, timeout=30)
        try:
            link.request(
                "POST",
                "/greengrass/v2/resolveComponentCandidates",
                body=json.dumps(request).encode(),
                headers={"content-type": "application/json"},
            )
            answer = link.getresponse()
            payload = answer.read()
            kind = answer.getheader("x-amzn-ErrorType")
        finally:
            link.close()
        return (
            answer.status,
            kind.split(":")[0] if kind else None,
            json.loads(payload) if payload else None,
        )

    def resolved(self, attributes: dict, name: str) -> list:
        """(version, ARN) pairs resolved; a 403 is retried while the policy attachment applies."""
        for attempt in range(8):
            status, kind, body = self.post(attributes, name)
            if status != 403 or attempt == 7:
                break
            time.sleep(min(2**attempt, 8))
        assert (status, kind) == (200, None), (
            f"resolving {name!r} on {attributes!r} was refused: {status} {kind!r} {body!r}"
        )
        return [(v["componentVersion"], v["arn"]) for v in body["resolvedComponentVersions"]]

    def refusal(self, attributes: dict, name: str):
        """(status, error type, body) of a refused request; an accepted one raises."""
        status, kind, body = self.post(attributes, name)
        if status == 200:
            raise AssertionError(
                f"the request on {attributes!r} was expected to be refused but resolved {body!r}"
            )
        return status, kind, body


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A core device naming a platform attribute with a blank value or a blank key is refused with
    400 InvalidRequestException naming the fault, and the same request with both filled in resolves.
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")
    address = _device_address(ctx, iot)
    folder = tempfile.mkdtemp(prefix="sim2real-ggblank-")
    ctx.on_cleanup(lambda: shutil.rmtree(folder, ignore_errors=True))
    core = _Core(address, _device_identity(ctx, iot, folder))

    name = ctx.unique_name("sim2real-ggblank-comp-")
    arn = _deployable_component(ctx, gg, name)
    linux = {"os": "linux", "architecture": "amd64"}

    # Control: both attributes filled in resolves the stored version.
    got = core.resolved(linux, name)
    assert got == [("1.0.0", arn)], f"the filled-in platform resolved {got!r}, expected 1.0.0"

    blank_value = {"os": "linux", "architecture": ""}
    got = core.refusal(blank_value, name)
    want = (
        400,
        "InvalidRequestException",
        {"message": "Invalid Input: Value of platform attribute architecture is blank"},
    )
    assert got == want, f"a blank attribute value gave {got!r}, expected {want!r}"

    blank_key = {"os": "linux", "": "amd64"}
    got = core.refusal(blank_key, name)
    want = (400, "InvalidRequestException", {"message": "Invalid Input: Platform attribute key is blank"})
    assert got == want, f"a blank attribute key gave {got!r}, expected {want!r}"

    # The refusals changed nothing: the filled-in platform still resolves the same version.
    got = core.resolved(linux, name)
    assert got == [("1.0.0", arn)], f"after the refusals the platform resolved {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
