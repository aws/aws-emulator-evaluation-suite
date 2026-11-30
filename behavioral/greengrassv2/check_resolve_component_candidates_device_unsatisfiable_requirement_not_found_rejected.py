"""resolve-component-candidates-device-unsatisfiable-requirement-not-found-rejected."""

from __future__ import annotations

import base64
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

CHECK = "resolve-component-candidates-device-unsatisfiable-requirement-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["greengrassv2"]

_LINUX = {"name": "linux-amd64", "attributes": {"os": "linux", "architecture": "amd64"}}
_WINDOWS = {"attributes": {"os": "windows"}}
# A data endpoint the account has just been given can take minutes to appear in DNS.
_DNS_WAIT_S = 900


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _data_endpoint(ctx, iot) -> tuple[str, int]:
    """The account's published data endpoint on the client-certificate port, once it resolves."""
    published = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    parsed = urllib.parse.urlsplit(ctx.endpoint_url(published, aws_port=8443))
    host, port = parsed.hostname, parsed.port or 443
    deadline = time.monotonic() + _DNS_WAIT_S
    while True:
        try:
            socket.getaddrinfo(host, port)
            return host, port
        except socket.gaierror as exc:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the published data endpoint did not resolve within {_DNS_WAIT_S}s: {exc}"
                ) from exc
            time.sleep(2)


def _retire_certificate(iot, cert_id: str) -> None:
    """Deactivate and delete a device certificate, waiting out a thing detach still settling."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    for attempt in range(6):
        try:
            iot.delete_certificate(certificateId=cert_id, forceDelete=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "DeleteConflictException" or attempt == 5:
                raise
            time.sleep(2**attempt)


def _core_device(ctx, iot, workdir: str) -> tuple[str, str]:
    """Register a core-device thing with an active certificate allowed to resolve candidates."""
    policy = ctx.unique_name("sim2real-ggres-pol-")
    statement = {
        "Effect": "Allow",
        "Action": ["greengrass:ResolveComponentCandidates"],
        "Resource": "*",
    }
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException")
    )
    thing = ctx.unique_name("sim2real-ggres-core-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException")
    )
    issued = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=issued["certificateId"]: _retire_certificate(iot, cid))
    cert_arn = issued["certificateArn"]
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_policy(policyName=policy, target=cert_arn),
            "ResourceNotFoundException",
        )
    )
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
            "ResourceNotFoundException",
        )
    )
    cert_path = os.path.join(workdir, "core.crt")
    key_path = os.path.join(workdir, "core.key")
    with open(cert_path, "w", encoding="utf-8") as fh:
        fh.write(issued["certificatePem"])
    with open(key_path, "w", encoding="utf-8") as fh:
        fh.write(issued["keyPair"]["PrivateKey"])
    os.chmod(key_path, 0o600)
    return cert_path, key_path


def _publish(ctx, gg, name: str, version: str) -> str:
    """Create a Linux component version and return its ARN once it is DEPLOYABLE."""
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": version,
        "ComponentDescription": "version resolution subject",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {}}],
    }
    arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: gg.delete_component(arn=a), "ResourceNotFoundException")
    )
    expected = f"arn:aws:greengrass:{ctx.region}:{ctx.account}:components:{name}:versions:{version}"
    assert arn == expected, (
        f"component version {version} was given an ARN not of the form "
        f"greengrass:<region>:<account>:components:<name>:versions:{version}"
    )
    deadline = time.monotonic() + 120
    state = gg.describe_component(arn=arn)["status"]["componentState"]
    while state not in ("DEPLOYABLE", "FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        state = gg.describe_component(arn=arn)["status"]["componentState"]
    assert state == "DEPLOYABLE", f"component version {version} settled in {state!r}, not DEPLOYABLE"
    return arn


class _Device:
    """A core device calling ResolveComponentCandidates over mutual TLS."""

    def __init__(self, ctx, endpoint: tuple[str, int], creds: tuple[str, str], name: str):
        verify = ctx.http_verify
        self.tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
        self.tls.load_cert_chain(*creds)
        self.endpoint = endpoint
        self.name = name

    def resolve(self, platform: dict, requirement: str):
        """(status, error code or None, decoded body) for one candidate of the component."""
        body = {
            "platform": platform,
            "componentCandidates": [
                {
                    "componentName": self.name,
                    "componentVersion": "1.0.0",
                    "versionRequirements": {"deploy": requirement},
                }
            ],
        }
        conn = http.client.HTTPSConnection(*self.endpoint, context=self.tls, timeout=30)
        try:
            conn.request(
                "POST",
                "/greengrass/v2/resolveComponentCandidates",
                body=json.dumps(body).encode(),
                headers={"content-type": "application/json"},
            )
            resp = conn.getresponse()
            raw = resp.read()
            error_type = resp.getheader("x-amzn-ErrorType")
        finally:
            conn.close()
        code = error_type.split(":")[0] if error_type else None
        return resp.status, code, json.loads(raw) if raw else None

    def accepted(self, platform: dict, requirement: str) -> list:
        """The resolved versions; a 403 is retried briefly while the new attachment settles."""
        for attempt in range(8):
            status, code, payload = self.resolve(platform, requirement)
            if status != 403 or attempt == 7:
                break
            time.sleep(min(2**attempt, 8))
        assert (status, code) == (200, None), (
            f"resolving {requirement!r} was refused with {status} {code!r}: {payload!r}"
        )
        return payload["resolvedComponentVersions"]

    def refused(self, platform: dict, requirement: str):
        """(status, code, message) of a refusal; an accepted call raises with what resolved."""
        status, code, payload = self.resolve(platform, requirement)
        if status == 200:
            raise AssertionError(
                f"requirement {requirement!r} on {platform!r} was expected to be refused, "
                f"but resolved {payload!r}"
            )
        return status, code, (payload or {}).get("message")


def _single(resolved: list) -> dict:
    assert len(resolved) == 1, f"expected exactly one resolved version, got {resolved!r}"
    return resolved[0]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A core device asking for a version no stored component version satisfies gets a 404 naming
    the requirement and platform, and the same request resolves once a satisfying version exists;
    a platform the recipe does not claim is refused with its own message.
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")
    endpoint = _data_endpoint(ctx, iot)
    workdir = tempfile.mkdtemp(prefix="sim2real-ggres-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    creds = _core_device(ctx, iot, workdir)

    name = ctx.unique_name("sim2real-ggres-comp-")
    device = _Device(ctx, endpoint, creds, name)
    first_arn = _publish(ctx, gg, name, "1.0.0")

    # Control: a requirement the stored 1.0.0 satisfies resolves to it, recipe included.
    chosen = _single(device.accepted(_LINUX, ">=1.0.0"))
    assert (chosen["componentName"], chosen["componentVersion"], chosen["arn"]) == (
        name, "1.0.0", first_arn
    ), f"'>=1.0.0' resolved {chosen!r}, expected 1.0.0 of the created component"
    recipe = json.loads(base64.b64decode(chosen["recipe"]))
    assert (recipe["ComponentName"], recipe["ComponentVersion"]) == (name, "1.0.0"), (
        f"the resolved recipe names {recipe.get('ComponentName')!r} "
        f"{recipe.get('ComponentVersion')!r}, not the resolved version"
    )

    # Break one thing: require a version above every stored one.
    status, code, message = device.refused(_LINUX, ">=2.0.0")
    assert (status, code) == (404, "ResourceNotFoundException"), (
        f"an unsatisfiable requirement gave {status} {code!r}, expected 404 "
        f"ResourceNotFoundException: {message!r}"
    )
    message = message or ""
    suffix = (
        " has no usable version satisfying requirements {deploy=>=2.0.0} "
        "for platform {os=linux, architecture=amd64}"
    )
    assert message.startswith("Component ") and message.endswith(suffix), (
        f"the unsatisfiable-requirement message {message!r} is not 'Component <name>{suffix}'"
    )
    assert name in message, f"the unsatisfiable-requirement message {message!r} omits {name!r}"

    # Restore: once 2.0.0 is stored, the identical request resolves to it.
    second_arn = _publish(ctx, gg, name, "2.0.0")
    deadline = time.monotonic() + 60
    status, code, payload = device.resolve(_LINUX, ">=2.0.0")
    while status != 200 and time.monotonic() < deadline:
        time.sleep(2)
        status, code, payload = device.resolve(_LINUX, ">=2.0.0")
    assert (status, code) == (200, None), (
        f"after storing 2.0.0, '>=2.0.0' was still refused with {status} {code!r}: {payload!r}"
    )
    chosen = _single(payload["resolvedComponentVersions"])
    assert (chosen["componentVersion"], chosen["arn"]) == ("2.0.0", second_arn), (
        f"after storing 2.0.0, '>=2.0.0' resolved {chosen!r}, expected the 2.0.0 version"
    )

    # A platform no stored recipe claims is refused with a platform message, not a version one.
    status, code, message = device.refused(_WINDOWS, ">=2.0.0")
    assert (status, code) == (404, "ResourceNotFoundException"), (
        f"an unclaimed platform gave {status} {code!r}, expected 404 "
        f"ResourceNotFoundException: {message!r}"
    )
    message = message or ""
    prefix = "The latest version of Component "
    suffix = (
        " satisfying requirements {deploy=>=2.0.0} doesn't claim platform "
        "{os=windows, runtime=aws_nucleus_classic} compatibility"
    )
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"the unclaimed-platform message {message!r} is not '{prefix}<name>{suffix}'"
    )
    assert name in message, f"the unclaimed-platform message {message!r} omits {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
