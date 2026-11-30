"""resolve-component-candidates-device-conflicting-requirements-not-found-rejected."""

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

CHECK = "resolve-component-candidates-device-conflicting-requirements-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["greengrassv2"]

_PLATFORM = {"name": "linux-amd64", "attributes": {"os": "linux", "architecture": "amd64"}}
# A data endpoint the account has just been given can take minutes to appear in DNS.
_RESOLVE_WAIT_S = 900


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _endpoint(ctx, iot) -> tuple[str, int]:
    """Host and port of the published data endpoint for client-certificate calls, once in DNS."""
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    url = urllib.parse.urlsplit(ctx.endpoint_url(address, aws_port=8443))
    target = (url.hostname, url.port or 443)
    deadline = time.monotonic() + _RESOLVE_WAIT_S
    while True:
        try:
            socket.getaddrinfo(*target)
            return target
        except socket.gaierror as exc:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"data endpoint still unresolvable after {_RESOLVE_WAIT_S}s: {exc}"
                ) from exc
            time.sleep(2)


def _drop_certificate(iot, cert_id: str) -> None:
    """Set the certificate INACTIVE and delete it, retrying while a principal detach settles."""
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


def _enrol(ctx, iot, folder: str) -> tuple[str, str]:
    """A thing holding an active certificate whose IoT policy grants candidate resolution."""
    policy_name = ctx.unique_name("sim2real-ggconf-pol-")
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "greengrass:ResolveComponentCandidates",
                "Resource": "*",
            }
        ],
    }
    iot.create_policy(policyName=policy_name, policyDocument=json.dumps(document))
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException")
    )
    thing_name = ctx.unique_name("sim2real-ggconf-core-")
    iot.create_thing(thingName=thing_name)
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_thing(thingName=thing_name), "ResourceNotFoundException")
    )
    keys = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=keys["certificateId"]: _drop_certificate(iot, cid))
    principal = keys["certificateArn"]
    iot.attach_policy(policyName=policy_name, target=principal)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_policy(policyName=policy_name, target=principal),
            "ResourceNotFoundException",
        )
    )
    iot.attach_thing_principal(thingName=thing_name, principal=principal)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_thing_principal(thingName=thing_name, principal=principal),
            "ResourceNotFoundException",
        )
    )
    pem = os.path.join(folder, "device-cert.pem")
    key = os.path.join(folder, "device-key.pem")
    with open(pem, "w", encoding="utf-8") as out:
        out.write(keys["certificatePem"])
    with open(key, "w", encoding="utf-8") as out:
        out.write(keys["keyPair"]["PrivateKey"])
    os.chmod(key, 0o600)
    return pem, key


def _component_version(ctx, gg, name: str, version: str) -> str:
    """Store one Linux version of ``name``; return its ARN after it reaches DEPLOYABLE."""
    recipe = json.dumps(
        {
            "RecipeFormatVersion": "2020-01-25",
            "ComponentName": name,
            "ComponentVersion": version,
            "ComponentDescription": "requirement intersection subject",
            "ComponentPublisher": "sim2real",
            "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {}}],
        }
    ).encode()
    arn = gg.create_component_version(inlineRecipe=recipe, tags={"sim2real": CHECK})["arn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: gg.delete_component(arn=a), "ResourceNotFoundException")
    )
    shape = f"arn:aws:greengrass:{ctx.region}:{ctx.account}:components:{name}:versions:{version}"
    assert arn == shape, (
        f"version {version}'s ARN is not greengrass:<region>:<account>:components:<name>:versions:"
        f"{version}"
    )
    deadline = time.monotonic() + 120
    while True:
        state = gg.describe_component(arn=arn)["status"]["componentState"]
        if state in ("DEPLOYABLE", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == "DEPLOYABLE", f"version {version} ended in {state!r} rather than DEPLOYABLE"
    return arn


def _call(ctx, target, pem_key, name: str, requirements: dict):
    """One mutual-TLS ResolveComponentCandidates call: (status, error code or None, body)."""
    verify = ctx.http_verify
    context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    context.load_cert_chain(*pem_key)
    request = {
        "platform": _PLATFORM,
        "componentCandidates": [
            {"componentName": name, "componentVersion": "1.0.0", "versionRequirements": requirements}
        ],
    }
    conn = http.client.HTTPSConnection(*target, context=context, timeout=30)
    try:
        conn.request(
            "POST",
            "/greengrass/v2/resolveComponentCandidates",
            body=json.dumps(request).encode(),
            headers={"content-type": "application/json"},
        )
        answer = conn.getresponse()
        raw = answer.read()
        kind = answer.getheader("x-amzn-ErrorType")
    finally:
        conn.close()
    return answer.status, kind.split(":")[0] if kind else None, json.loads(raw) if raw else None


def _picked(ctx, target, pem_key, name: str, requirements: dict) -> tuple[str, str]:
    """(version, arn) of the single version resolved; a 403 retries while the policy attaches."""
    for attempt in range(8):
        status, code, body = _call(ctx, target, pem_key, name, requirements)
        if status != 403 or attempt == 7:
            break
        time.sleep(min(2**attempt, 8))
    assert (status, code) == (200, None), (
        f"requirements {requirements!r} were refused: {status} {code!r} {body!r}"
    )
    found = body["resolvedComponentVersions"]
    assert len(found) == 1, f"requirements {requirements!r} resolved {found!r}, not one version"
    return found[0]["componentVersion"], found[0]["arn"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A core device resolves the highest stored version meeting every requirement on a component,
    and requirements no version meets together are refused as not found (404), not as a conflict.
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")
    target = _endpoint(ctx, iot)
    folder = tempfile.mkdtemp(prefix="sim2real-ggconf-")
    ctx.on_cleanup(lambda: shutil.rmtree(folder, ignore_errors=True))
    pem_key = _enrol(ctx, iot, folder)

    name = ctx.unique_name("sim2real-ggconf-comp-")
    arns = {v: _component_version(ctx, gg, name, v) for v in ("1.0.0", "2.0.0", "3.0.0")}

    # One open requirement takes the latest stored version, polled until the newest is visible.
    deadline = time.monotonic() + 60
    got = _picked(ctx, target, pem_key, name, {"a": ">=1.0.0"})
    while got[0] != "3.0.0" and time.monotonic() < deadline:
        time.sleep(2)
        got = _picked(ctx, target, pem_key, name, {"a": ">=1.0.0"})
    assert got == ("3.0.0", arns["3.0.0"]), f"'>=1.0.0' alone resolved {got!r}, expected 3.0.0"

    # Two requirements that overlap take the highest version inside both, not the latest.
    got = _picked(ctx, target, pem_key, name, {"a": ">=1.0.0", "b": "<3.0.0"})
    assert got == ("2.0.0", arns["2.0.0"]), (
        f"'>=1.0.0' with '<3.0.0' resolved {got!r}, expected 2.0.0"
    )

    # Two requirements with no common version: refused as not found, with both requirements named.
    conflicting = {"a": ">2.5.0", "b": "<1.5.0"}
    status, code, body = _call(ctx, target, pem_key, name, conflicting)
    if status == 200:
        raise AssertionError(f"conflicting requirements were accepted and resolved {body!r}")
    message = (body or {}).get("message") or ""
    assert (status, code) == (404, "ResourceNotFoundException"), (
        f"conflicting requirements gave {status} {code!r}, expected 404 "
        f"ResourceNotFoundException: {message!r}"
    )
    # The requirements sit between a fixed head and tail, in an order the call does not fix.
    suffix = " for platform {os=linux, architecture=amd64}"
    assert message.startswith("Component ") and message.endswith(suffix), (
        f"the conflicting-requirements message {message!r} is not 'Component <name> ...{suffix}'"
    )
    for fragment in (
        f"{name} has no usable version satisfying requirements {{",
        "a=>2.5.0",
        "b=<1.5.0",
    ):
        assert fragment in message, (
            f"the conflicting-requirements message {message!r} lacks {fragment!r}"
        )

    # The refusal left the stored versions as they were: the overlapping pair still resolves.
    got = _picked(ctx, target, pem_key, name, {"a": ">=1.0.0", "b": "<3.0.0"})
    assert got == ("2.0.0", arns["2.0.0"]), (
        f"after the refusal, '>=1.0.0' with '<3.0.0' resolved {got!r}, expected 2.0.0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
