"""resolve-component-candidates-device-candidate-length-bounds-unenforced."""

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

CHECK = "resolve-component-candidates-device-candidate-length-bounds-unenforced"
GROUP = "validation"
SERVICES = ["greengrassv2"]

_MISSING = "ResourceNotFoundException"
_PATH = "/greengrass/v2/resolveComponentCandidates"
_PLATFORM = {"os": "linux", "architecture": "amd64"}
_REQUIREMENT = {"floor": ">=1.0.0"}
# A data endpoint issued moments ago may take minutes to answer in DNS.
_RESOLVE_WAIT_S = 900


def _quietly(call, *absent: str):
    """Teardown that runs ``call`` and swallows only the listed not-found codes."""

    def run_it() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return run_it


def _data_host(ctx, iot) -> tuple[str, int]:
    """The ATS data endpoint's host and port, once its name resolves."""
    raw = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    split = urllib.parse.urlsplit(ctx.endpoint_url(raw, aws_port=8443))
    target = (split.hostname, split.port or 443)
    deadline = time.monotonic() + _RESOLVE_WAIT_S
    while True:
        try:
            socket.getaddrinfo(*target)
            return target
        except socket.gaierror as exc:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"no DNS answer for the data endpoint within {_RESOLVE_WAIT_S}s: {exc}"
                ) from exc
            time.sleep(2)


def _retire_certificate(iot, cert_id: str) -> None:
    """Set the certificate INACTIVE and force-delete it, waiting out a pending detach."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    delay = 1
    for remaining in range(5, -1, -1):
        try:
            iot.delete_certificate(certificateId=cert_id, forceDelete=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == _MISSING:
                return
            if code != "DeleteConflictException" or remaining == 0:
                raise
            time.sleep(delay)
            delay *= 2


def _client_tls(verify) -> ssl.SSLContext:
    """A client TLS context that checks the server the way the endpoint's ``http_verify`` says."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _mutual_tls(ctx, iot, workdir: str) -> ssl.SSLContext:
    """A TLS context holding a fresh device certificate allowed to resolve candidates."""
    thing = ctx.unique_name("sim2real-gglen-dev-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_quietly(lambda: iot.delete_thing(thingName=thing), _MISSING))
    policy = ctx.unique_name("sim2real-gglen-pol-")
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "greengrass:ResolveComponentCandidates", "Resource": "*"}
        ],
    }
    iot.create_policy(policyName=policy, policyDocument=json.dumps(document))
    ctx.on_cleanup(_quietly(lambda: iot.delete_policy(policyName=policy), _MISSING))
    issued = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=issued["certificateId"]: _retire_certificate(iot, cid))
    cert_arn = issued["certificateArn"]
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(
        _quietly(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn), _MISSING)
    )
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_quietly(lambda: iot.detach_policy(policyName=policy, target=cert_arn), _MISSING))
    crt = os.path.join(workdir, "core.crt")
    key = os.path.join(workdir, "core.key")
    with open(crt, "w", encoding="utf-8") as out:
        out.write(issued["certificatePem"])
    with open(key, "w", encoding="utf-8") as out:
        out.write(issued["keyPair"]["PrivateKey"])
    os.chmod(key, 0o600)
    context = _client_tls(ctx.http_verify)
    context.load_cert_chain(crt, key)
    return context


def _stored_version(ctx, gg, component: str) -> str:
    """Publish component version 1.0.0 for Linux and return its ARN after it turns DEPLOYABLE."""
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "1.0.0",
        "ComponentDescription": "candidate length target",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {}}],
    }
    arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_quietly(lambda: gg.delete_component(arn=arn), _MISSING))
    expected = f"arn:aws:greengrass:{ctx.region}:{ctx.account}:components:{component}:versions:1.0.0"
    assert arn == expected, "the published version's ARN does not name this component at 1.0.0"
    deadline = time.monotonic() + 120
    state = None
    while time.monotonic() < deadline:
        state = gg.describe_component(arn=arn)["status"]["componentState"]
        if state in ("DEPLOYABLE", "FAILED"):
            break
        time.sleep(2)
    assert state == "DEPLOYABLE", f"the published version ended {state!r}, not DEPLOYABLE"
    return arn


def _ask(target, context, component: str, current: str):
    """Send one candidate for ``component`` at device version ``current``; return the answer."""
    payload = {
        "platform": {"attributes": _PLATFORM},
        "componentCandidates": [
            {
                "componentName": component,
                "componentVersion": current,
                "versionRequirements": _REQUIREMENT,
            }
        ],
    }
    conn = http.client.HTTPSConnection(*target, context=context, timeout=30)
    try:
        conn.request(
            "POST", _PATH, body=json.dumps(payload).encode(),
            headers={"content-type": "application/json"},
        )
        reply = conn.getresponse()
        raw = reply.read()
        error_type = reply.getheader("x-amzn-ErrorType")
    finally:
        conn.close()
    return (
        reply.status,
        error_type.split(":")[0] if error_type else None,
        json.loads(raw) if raw else None,
    )


def _resolves(target, context, component: str, current: str) -> list:
    """Versions and ARNs a 200 answer lists; a 403 is re-asked while the policy attaches."""
    for attempt in range(8):
        status, error_type, body = _ask(target, context, component, current)
        if status != 403 or attempt == 7:
            break
        time.sleep(min(2**attempt, 8))
    assert (status, error_type) == (200, None), (
        f"{len(current)}-character device version of {len(component)}-character name was "
        f"refused: {status} {error_type!r} {body!r}"
    )
    return [(row["componentVersion"], row["arn"]) for row in body["resolvedComponentVersions"]]


def _not_found(component: str) -> tuple:
    """The 404 answer for a candidate no stored version satisfies on the Linux platform."""
    return (
        404,
        _MISSING,
        {
            "message": f"Component {component} has no usable version satisfying requirements "
            "{floor=>=1.0.0} for platform {os=linux, architecture=amd64}"
        },
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The device data plane enforces neither candidate length bound the model declares: a
    129-character component name is looked up and answered not found exactly as a 128-character
    one is, and a 65-character device version resolves exactly as a 64-character one does.
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")
    target = _data_host(ctx, iot)
    workdir = tempfile.mkdtemp(prefix="sim2real-gglen-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    context = _mutual_tls(ctx, iot, workdir)

    component = ctx.unique_name("sim2real-gglen-comp-")
    arn = _stored_version(ctx, gg, component)
    stored = [("1.0.0", arn)]

    # Version: 64 characters is the declared maximum, 65 is one past it.
    at_bound = "1.0.0-" + "b" * 58
    past_bound = at_bound + "b"
    assert (len(at_bound), len(past_bound)) == (64, 65)
    got = _resolves(target, context, component, at_bound)
    assert got == stored, f"a 64-character device version resolved {got!r}, expected 1.0.0"
    got = _resolves(target, context, component, past_bound)
    assert got == stored, f"a 65-character device version resolved {got!r}, expected 1.0.0"

    # Name: 128 characters is the declared maximum, 129 is one past it; neither is stored.
    name_128 = component + "n" * (128 - len(component))
    name_129 = name_128 + "n"
    assert (len(name_128), len(name_129)) == (128, 129)
    for absent in (name_128, name_129):
        got = _ask(target, context, absent, "1.0.0")
        want = _not_found(absent)
        assert got == want, f"a {len(absent)}-character unknown name gave {got!r}, expected {want!r}"

    # The stored component still resolves at an ordinary device version.
    got = _resolves(target, context, component, "1.0.0")
    assert got == stored, f"the stored component then resolved {got!r}, expected 1.0.0"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
