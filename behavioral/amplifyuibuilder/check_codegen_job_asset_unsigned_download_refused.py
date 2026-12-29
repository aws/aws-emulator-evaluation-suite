"""codegen-job-asset-unsigned-download-refused."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codegen-job-asset-unsigned-download-refused"
GROUP = "codegen"
SERVICES = ["amplifyuibuilder"]

_APP_ID = re.compile(r"d[a-z0-9]{1,19}")
_ENTITY_ID = re.compile(r"c-[A-Za-z0-9]{18}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on failure, except for the listed not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(uib, app_id: str, env: str, job_id: str, budget_s: float) -> dict:
    """Read the job until it reports succeeded or failed, within ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    while True:
        job = uib.get_codegen_job(appId=app_id, environmentName=env, id=job_id)["job"]
        if job["status"] in ("succeeded", "failed"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"codegen job is {job['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _get(ctx, url: str) -> tuple[int, bytes]:
    """HTTP status and body of a plain GET; an HTTP error answer is returned, not raised."""
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A finished codegen job's generated code is served only through its presigned download
    address: the address as returned serves the manifest, and the same object without the
    signature query is refused AccessDenied.
    """
    amp = ctx.client("amplify")
    uib = ctx.client("amplifyuibuilder")
    app_id = amp.create_app(name=ctx.unique_name("sim2real-behav-uibsig-"), tags={"sim2real": CHECK})["app"]["appId"]
    ctx.on_cleanup(_teardown(lambda: amp.delete_app(appId=app_id), "NotFoundException"))
    assert _APP_ID.fullmatch(app_id), f"app id of length {len(app_id)} is not d and 1-19 of [a-z0-9]"
    env = "sim2realsigned"
    label = "Signed" + ctx.unique_name("x")[-6:].replace("-", "")

    cid = uib.create_component(
        appId=app_id,
        environmentName=env,
        componentToCreate={
            "name": label,
            "componentType": "Text",
            "properties": {"children": {"value": "private output"}},
            "variants": [],
            "overrides": {},
            "bindingProperties": {},
            "schemaVersion": "1.0",
            "tags": {"sim2real": CHECK},
        },
    )["entity"]["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: uib.delete_component(appId=app_id, environmentName=env, id=cid),
            "ResourceNotFoundException",
        )
    )
    assert _ENTITY_ID.fullmatch(cid), f"component id of length {len(cid)} is not c- and 18 alphanumerics"

    job_id = uib.start_codegen_job(
        appId=app_id,
        environmentName=env,
        codegenJobToCreate={
            "renderConfig": {
                "react": {
                    "module": "es2020",
                    "target": "es2015",
                    "script": "jsx",
                    "apiConfiguration": {"noApiConfig": {}},
                }
            },
            "autoGenerateForms": False,
        },
    )["entity"]["id"]
    ctx.on_cleanup(lambda: _settled(uib, app_id, env, job_id, 240))
    assert _ENTITY_ID.fullmatch(job_id), f"job id of length {len(job_id)} is not c- and 18 alphanumerics"

    left = ctx.time_left()
    left = 300.0 if left is None else left
    job = _settled(uib, app_id, env, job_id, min(240.0, max(30.0, left - 60)))
    assert job["status"] == "succeeded", f"codegen job ended {job['status']!r}: {job.get('statusMessage')!r}"

    signed = ctx.endpoint_url(job["asset"]["downloadUrl"])
    bare, sep, query = signed.partition("?")
    assert sep and "X-Amz-Signature=" in query, "the download address carries no signature query"
    assert bare.endswith(f"/{app_id}/{job_id}/manifest.json"), "the download address does not name this job's manifest"

    status, body = _get(ctx, signed)
    assert status == 200, f"the presigned address answered {status}: {body[:300]!r}"
    listed = sorted(f["schemaName"] for f in json.loads(body)["Output"] if f["fileName"].endswith(".jsx"))
    assert listed == [label], f"the manifest lists components {listed!r}, expected only {label!r}"

    status, body = _get(ctx, bare)
    assert status == 403, f"the address without its signature answered {status}: {body[:300]!r}"
    err = ET.fromstring(body)
    got = (err.findtext("Code"), err.findtext("Message"))
    assert got == ("AccessDenied", "Access Denied"), f"the unsigned read was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
