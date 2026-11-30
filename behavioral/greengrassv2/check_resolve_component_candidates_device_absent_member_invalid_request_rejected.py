"""resolve-component-candidates-device-absent-member-invalid-request-rejected."""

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

CHECK = "resolve-component-candidates-device-absent-member-invalid-request-rejected"
GROUP = "validation"
SERVICES = ["greengrassv2"]

_PLATFORM = {"name": "linux-amd64", "attributes": {"os": "linux", "architecture": "amd64"}}
# A data endpoint the account has just been given can take minutes to appear in DNS.
_LOOKUP_WAIT_S = 900


def _teardown(undo, *not_found: str):
    """Wrap ``undo()`` so a failed delete raises unless AWS says the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reachable_endpoint(ctx, iot) -> tuple[str, int]:
    """The published data endpoint at the client-certificate port, after its name resolves."""
    published = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    split = urllib.parse.urlsplit(ctx.endpoint_url(published, aws_port=8443))
    where = (split.hostname, split.port or 443)
    deadline = time.monotonic() + _LOOKUP_WAIT_S
    while True:
        try:
            socket.getaddrinfo(*where)
            return where
        except socket.gaierror as exc:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"no DNS answer for the data endpoint within {_LOOKUP_WAIT_S}s: {exc}"
                ) from exc
            time.sleep(2)


def _remove_certificate(iot, cert_id: str) -> None:
    """Deactivate, then delete; a thing detach still in flight is waited out with backoff."""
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


def _device_tls(ctx, iot, scratch: str) -> ssl.SSLContext:
    """A TLS context presenting a fresh core-device certificate allowed to resolve candidates."""
    policy_name = ctx.unique_name("sim2real-ggval-pol-")
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["greengrass:ResolveComponentCandidates"], "Resource": ["*"]}
        ],
    }
    iot.create_policy(policyName=policy_name, policyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException")
    )
    device = ctx.unique_name("sim2real-ggval-core-")
    iot.create_thing(thingName=device)
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_thing(thingName=device), "ResourceNotFoundException")
    )
    minted = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=minted["certificateId"]: _remove_certificate(iot, cid))
    arn = minted["certificateArn"]
    iot.attach_policy(policyName=policy_name, target=arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_policy(policyName=policy_name, target=arn),
            "ResourceNotFoundException",
        )
    )
    iot.attach_thing_principal(thingName=device, principal=arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_thing_principal(thingName=device, principal=arn),
            "ResourceNotFoundException",
        )
    )
    cert_file = os.path.join(scratch, "identity.pem")
    key_file = os.path.join(scratch, "identity.key")
    with open(cert_file, "w", encoding="utf-8") as handle:
        handle.write(minted["certificatePem"])
    with open(key_file, "w", encoding="utf-8") as handle:
        handle.write(minted["keyPair"]["PrivateKey"])
    os.chmod(key_file, 0o600)
    verify = ctx.http_verify
    context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    context.load_cert_chain(cert_file, key_file)
    return context


def _stored_version(ctx, gg, name: str) -> str:
    """Store version 1.0.0 of ``name`` for Linux and return its ARN once DEPLOYABLE."""
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": "1.0.0",
        "ComponentDescription": "request validation subject",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {}}],
    }
    arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=arn), "ResourceNotFoundException"))
    shape = f"arn:aws:greengrass:{ctx.region}:{ctx.account}:components:{name}:versions:1.0.0"
    assert arn == shape, (
        "the stored version's ARN is not greengrass:<region>:<account>:components:<name>:"
        "versions:1.0.0"
    )
    deadline = time.monotonic() + 120
    state = gg.describe_component(arn=arn)["status"]["componentState"]
    while state not in ("DEPLOYABLE", "FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        state = gg.describe_component(arn=arn)["status"]["componentState"]
    assert state == "DEPLOYABLE", f"the component version ended in {state!r}, not DEPLOYABLE"
    return arn


def _send(where, context, payload: bytes):
    """POST raw bytes to ResolveComponentCandidates: (status, error code or None, parsed body)."""
    conn = http.client.HTTPSConnection(*where, context=context, timeout=30)
    try:
        conn.request(
            "POST",
            "/greengrass/v2/resolveComponentCandidates",
            body=payload,
            headers={"content-type": "application/json"},
        )
        reply = conn.getresponse()
        raw = reply.read()
        error_type = reply.getheader("x-amzn-ErrorType")
    finally:
        conn.close()
    return reply.status, error_type.split(":")[0] if error_type else None, (
        json.loads(raw) if raw else None
    )


def _encode(request: dict) -> bytes:
    return json.dumps(request).encode()


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A core device's request missing its candidate list or its platform, or not valid JSON, is
    refused with 400 InvalidRequestException and an empty JSON object body, while an empty candidate list is
    accepted and resolves nothing.
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")
    where = _reachable_endpoint(ctx, iot)
    scratch = tempfile.mkdtemp(prefix="sim2real-ggval-")
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    context = _device_tls(ctx, iot, scratch)

    name = ctx.unique_name("sim2real-ggval-comp-")
    arn = _stored_version(ctx, gg, name)
    candidates = [
        {"componentName": name, "componentVersion": "1.0.0", "versionRequirements": {"d": "1.0.0"}}
    ]
    full = {"platform": _PLATFORM, "componentCandidates": candidates}

    # Control: the complete request resolves the stored version (retrying a 403 while the new
    # policy attachment settles).
    for attempt in range(8):
        status, code, body = _send(where, context, _encode(full))
        if status != 403 or attempt == 7:
            break
        time.sleep(min(2**attempt, 8))
    assert (status, code) == (200, None), f"the complete request was refused: {status} {code!r} {body!r}"
    resolved = [(v["componentVersion"], v["arn"]) for v in body["resolvedComponentVersions"]]
    assert resolved == [("1.0.0", arn)], f"the complete request resolved {resolved!r}, expected 1.0.0"

    # The legal neighbour of an absent list: an empty one is accepted and resolves nothing.
    got = _send(where, context, _encode({"platform": _PLATFORM, "componentCandidates": []}))
    assert got == (200, None, {"resolvedComponentVersions": []}), (
        f"an empty candidate list gave {got!r}, expected 200 with no resolved versions"
    )

    refused = (400, "InvalidRequestException", {})
    got = _send(where, context, _encode({"platform": _PLATFORM}))
    assert got == refused, f"a request without componentCandidates gave {got!r}, expected {refused!r}"
    got = _send(where, context, _encode({"componentCandidates": candidates}))
    assert got == refused, f"a request without platform gave {got!r}, expected {refused!r}"
    got = _send(where, context, _encode(full)[:-1])
    assert got == refused, f"a truncated JSON body gave {got!r}, expected {refused!r}"

    # The refusals changed nothing: the complete request still resolves the same version.
    status, code, body = _send(where, context, _encode(full))
    after = [(v["componentVersion"], v["arn"]) for v in (body or {}).get("resolvedComponentVersions", [])]
    assert (status, code, after) == (200, None, [("1.0.0", arn)]), (
        f"after the refusals the complete request gave {status} {code!r} {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
