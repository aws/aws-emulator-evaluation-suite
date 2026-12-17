"""resolve-component-candidates-device-never-created-component-not-found-rejected."""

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

CHECK = "resolve-component-candidates-device-never-created-component-not-found-rejected"
GROUP = "data-plane"
SERVICES = ["greengrassv2"]

_MISSING = "ResourceNotFoundException"
_PLATFORM = {"name": "linux-amd64", "attributes": {"os": "linux", "architecture": "amd64"}}
_REQUIREMENT = {"want": ">=1.0.0"}
# How long a freshly issued data endpoint may take to resolve in DNS.
_NAME_WAIT_S = 900


def _cleanup_of(step, *absent: str):
    """Run ``step`` at teardown; only the resource's own not-found codes are swallowed."""

    def go() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _endpoint(ctx, iot) -> tuple[str, int]:
    """The ATS data endpoint at its client-certificate port, once its name resolves."""
    published = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    url = urllib.parse.urlsplit(ctx.endpoint_url(published, aws_port=8443))
    target = (url.hostname, url.port or 443)
    limit = time.monotonic() + _NAME_WAIT_S
    while True:
        try:
            socket.getaddrinfo(*target)
            return target
        except socket.gaierror as exc:
            if time.monotonic() > limit:
                raise AssertionError(f"no DNS answer for the data endpoint in {_NAME_WAIT_S}s: {exc}") from exc
            time.sleep(2)


def _delete_certificate(iot, cert_id: str) -> None:
    """Make the certificate INACTIVE and delete it, waiting out a thing detach in progress."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    for attempt in range(6):
        try:
            iot.delete_certificate(certificateId=cert_id, forceDelete=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == _MISSING:
                return
            if code != "DeleteConflictException" or attempt == 5:
                raise
            time.sleep(2**attempt)


def _provision_core(ctx, iot, scratch: str) -> ssl.SSLContext:
    """A thing and an active certificate permitted to resolve candidates, as a TLS identity."""
    policy = ctx.unique_name("sim2real-ggmiss-pol-")
    statement = {"Effect": "Allow", "Action": "greengrass:ResolveComponentCandidates", "Resource": "*"}
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(_cleanup_of(lambda: iot.delete_policy(policyName=policy), _MISSING))
    thing = ctx.unique_name("sim2real-ggmiss-core-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_cleanup_of(lambda: iot.delete_thing(thingName=thing), _MISSING))
    material = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=material["certificateId"]: _delete_certificate(iot, cid))
    cert_arn = material["certificateArn"]
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_cleanup_of(lambda: iot.detach_policy(policyName=policy, target=cert_arn), _MISSING))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(
        _cleanup_of(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn), _MISSING)
    )
    crt = os.path.join(scratch, "core-device.crt")
    key = os.path.join(scratch, "core-device.key")
    with open(crt, "w", encoding="utf-8") as out:
        out.write(material["certificatePem"])
    with open(key, "w", encoding="utf-8") as out:
        out.write(material["keyPair"]["PrivateKey"])
    os.chmod(key, 0o600)
    tls = _ssl_context(ctx.http_verify)
    tls.load_cert_chain(crt, key)
    return tls


def _store(ctx, gg, name: str) -> str:
    """Store version 1.0.0 of ``name`` for Linux; return its ARN after it is DEPLOYABLE."""
    recipe = json.dumps(
        {
            "RecipeFormatVersion": "2020-01-25",
            "ComponentName": name,
            "ComponentVersion": "1.0.0",
            "ComponentDescription": "candidate lookup subject",
            "ComponentPublisher": "sim2real",
            "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {}}],
        }
    ).encode()
    arn = gg.create_component_version(inlineRecipe=recipe, tags={"sim2real": CHECK})["arn"]
    ctx.on_cleanup(_cleanup_of(lambda a=arn: gg.delete_component(arn=a), _MISSING))
    form = f"arn:aws:greengrass:{ctx.region}:{ctx.account}:components:{name}:versions:1.0.0"
    assert arn == form, "a stored version's ARN is not components:<name>:versions:1.0.0 here"
    until = time.monotonic() + 120
    state = gg.describe_component(arn=arn)["status"]["componentState"]
    while state not in ("DEPLOYABLE", "FAILED") and time.monotonic() < until:
        time.sleep(2)
        state = gg.describe_component(arn=arn)["status"]["componentState"]
    assert state == "DEPLOYABLE", f"the stored version of a component ended {state!r}"
    return arn


def _resolve(target, tls, names: list):
    """POST one request listing ``names`` in order: (status, error type or None, body)."""
    request = {
        "platform": _PLATFORM,
        "componentCandidates": [
            {"componentName": n, "componentVersion": "1.0.0", "versionRequirements": _REQUIREMENT}
            for n in names
        ],
    }
    conn = http.client.HTTPSConnection(*target, context=tls, timeout=30)
    try:
        conn.request(
            "POST",
            "/greengrass/v2/resolveComponentCandidates",
            body=json.dumps(request).encode(),
            headers={"content-type": "application/json"},
        )
        reply = conn.getresponse()
        data = reply.read()
        error_type = reply.getheader("x-amzn-ErrorType")
    finally:
        conn.close()
    return reply.status, error_type.split(":")[0] if error_type else None, json.loads(data) if data else None


def _missing_reply(name: str, after_a_resolved_candidate: bool):
    """The 404 naming ``name``; once an earlier candidate resolved, the platform carries its runtime."""
    platform = (
        "{os=linux, runtime=aws_nucleus_classic, architecture=amd64}"
        if after_a_resolved_candidate
        else "{os=linux, architecture=amd64}"
    )
    message = (
        f"Component {name} has no usable version satisfying requirements {{want=>=1.0.0}} "
        f"for platform {platform}"
    )
    return 404, _MISSING, {"message": message}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A core device listing a component no account version exists for is refused 404 naming the
    first such candidate, with nothing resolved for the stored ones beside it; once that component
    is stored, the identical request resolves every candidate.
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")
    target = _endpoint(ctx, iot)
    scratch = tempfile.mkdtemp(prefix="sim2real-ggmiss-")
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    tls = _provision_core(ctx, iot, scratch)

    stored = ctx.unique_name("sim2real-ggmiss-have-")
    stored_arn = _store(ctx, gg, stored)
    absent = ctx.unique_name("sim2real-ggmiss-want-")
    also_absent = ctx.unique_name("sim2real-ggmiss-also-")

    # Control: the stored component alone resolves (a 403 is retried while the policy attaches).
    for attempt in range(8):
        status, code, body = _resolve(target, tls, [stored])
        if status != 403 or attempt == 7:
            break
        time.sleep(min(2**attempt, 8))
    assert (status, code) == (200, None), f"the stored component was refused: {status} {code!r} {body!r}"
    got = [(v["componentName"], v["arn"]) for v in body["resolvedComponentVersions"]]
    assert got == [(stored, stored_arn)], f"the stored component resolved {got!r}"

    got = _resolve(target, tls, [absent])
    want = _missing_reply(absent, after_a_resolved_candidate=False)
    assert got == want, f"a never-created component alone gave {got!r}, expected {want!r}"

    # Beside a resolvable candidate the whole request fails; no partial resolution comes back.
    got = _resolve(target, tls, [stored, absent])
    want = _missing_reply(absent, after_a_resolved_candidate=True)
    assert got == want, f"a stored and a never-created component gave {got!r}, expected {want!r}"

    # Of two missing candidates, the first in request order is the one named.
    got = _resolve(target, tls, [absent, also_absent])
    want = _missing_reply(absent, after_a_resolved_candidate=False)
    assert got == want, f"two never-created components gave {got!r}, expected {want!r}"

    # Restore: once the missing component is stored, the identical mixed request resolves both.
    absent_arn = _store(ctx, gg, absent)
    deadline = time.monotonic() + 60
    status, code, body = _resolve(target, tls, [stored, absent])
    while status != 200 and time.monotonic() < deadline:
        time.sleep(2)
        status, code, body = _resolve(target, tls, [stored, absent])
    assert (status, code) == (200, None), (
        f"after storing the missing component the mixed request gave {status} {code!r} {body!r}"
    )
    got = sorted((v["componentName"], v["arn"]) for v in body["resolvedComponentVersions"])
    assert got == sorted([(stored, stored_arn), (absent, absent_arn)]), (
        f"the mixed request resolved {got!r}, expected both stored versions"
    )

    # The pair that was missing two now fails only on the one still never created.
    got = _resolve(target, tls, [absent, also_absent])
    want = _missing_reply(also_absent, after_a_resolved_candidate=True)
    assert got == want, f"with the first now stored, the pair gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
