"""update-workflow-version-unknown-storage-type-rejected-keeps-readme."""
from __future__ import annotations

import io
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-workflow-version-unknown-storage-type-rejected-keeps-readme"
GROUP = "state"
SERVICES = ["omics"]

_DEFINITION = """version 1.0

workflow doubler {
  call twice
}

task twice {
  command <<<
    echo 8
  >>>
  output {
    String doubled = read_string(stdout())
  }
}
"""
_TAGS = {"sim2real": "update-workflow-version-refusal"}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """UpdateWorkflowVersion naming a storage type outside STATIC and DYNAMIC is refused whole: the
    readme it carried is not served and storage is unchanged, until the same update with STATIC
    succeeds and the version's readme URL serves the new markdown.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_UpdateWorkflowVersion.html
    Reference: https://docs.aws.amazon.com/omics/latest/dev/workflow-versions.html
    """
    omics = ctx.client("omics")
    created = omics.create_workflow(
        name=ctx.unique_name("sim2real-behav-wfv-refuse-"),
        engine="WDL",
        definitionZip=_zip_definition(),
        requestId=str(uuid.uuid4()),
        tags=_TAGS,
    )
    wf_id = created["id"]
    ctx.on_cleanup(_teardown(lambda w=wf_id: _delete_workflow(ctx, omics, w), "ResourceNotFoundException"))
    assert wf_id.isdigit(), f"workflow id should be all digits, got {len(wf_id)} chars"
    _until_active(ctx, lambda: omics.get_workflow(id=wf_id))

    version = ctx.unique_name("sim2real-v-")
    original = f"# doubler {version[-6:]}\n\nDoubles one integer.\n"
    made = omics.create_workflow_version(
        workflowId=wf_id,
        versionName=version,
        engine="WDL",
        definitionZip=_zip_definition(),
        storageType="DYNAMIC",
        readmeMarkdown=original,
        requestId=str(uuid.uuid4()),
        tags=_TAGS,
    )
    ctx.on_cleanup(
        _teardown(
            lambda w=wf_id, v=version: _delete_version(ctx, omics, w, v), "ResourceNotFoundException"
        )
    )
    assert made["versionName"] == version, f"CreateWorkflowVersion echoed versionName {made['versionName']!r}"

    def read_version():
        return omics.get_workflow_version(workflowId=wf_id, versionName=version, export=["README"])

    before = _until_active(ctx, read_version)
    assert _fetch(ctx, before["readme"]) == original, "the version's readme URL does not serve its create-time markdown"

    revised = f"# doubler {version[-6:]}, revised\n\nDoubles one integer on static storage.\n"
    code, message = _refusal(
        lambda: omics.update_workflow_version(
            workflowId=wf_id, versionName=version, readmeMarkdown=revised, storageType="EPHEMERAL"
        )
    )
    assert code == "ValidationException", f"the unknown storage type drew {code!r}, expected ValidationException"
    members = message[message.rfind("[") + 1 : -1].split(", ")
    assert {"STATIC", "DYNAMIC"} <= set(members), f"the refusal lists the storage types {members!r}"
    template = (
        "1 validation error detected: Value 'EPHEMERAL' at 'storageType' failed to satisfy constraint:"
        f" Member must satisfy enum value set: [{', '.join(members)}]"
    )
    assert message == template, f"the refusal message {message!r} is outside the storageType enum template"

    unchanged = read_version()
    served = _fetch(ctx, unchanged["readme"])
    assert served == original, f"after the refused update the readme URL served {served!r}, expected {original!r}"
    assert unchanged["storageType"] == "DYNAMIC", (
        f"after the refused update storageType is {unchanged['storageType']!r}, expected 'DYNAMIC'"
    )
    assert "storageCapacity" not in unchanged, (
        f"after the refused update storageCapacity is {unchanged['storageCapacity']!r}, expected none"
    )

    omics.update_workflow_version(
        workflowId=wf_id,
        versionName=version,
        readmeMarkdown=revised,
        storageType="STATIC",
        storageCapacity=1200,
    )
    after = _until_active(ctx, read_version, lambda got: got.get("storageType") == "STATIC")
    served = _fetch(ctx, after["readme"])
    assert served == revised, f"after the accepted update the readme URL served {served!r}, expected {revised!r}"
    storage = (after["storageType"], after.get("storageCapacity"))
    assert storage == ("STATIC", 1200), f"after the accepted update storage is {storage!r}, expected ('STATIC', 1200)"


def _zip_definition() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _DEFINITION)
    return buf.getvalue()


def _fetch(ctx, published: str) -> str:
    resp = requests.get(ctx.endpoint_url(published), verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"readme URL answered HTTP {resp.status_code}"
    return resp.content.decode("utf-8")


def _until_active(ctx, read, also=lambda got: True) -> dict:
    """read() polled until its status is ACTIVE and ``also`` holds; FAILED or the deadline raises."""
    left = ctx.time_left()
    end = time.monotonic() + (300.0 if left is None else max(20.0, min(300.0, left - 60.0)))
    while True:
        got = read()
        if got["status"] == "FAILED":
            raise AssertionError(f"resource reached FAILED: {got.get('statusMessage')!r}")
        if got["status"] == "ACTIVE" and also(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"resource still {got['status']!r} at the deadline")
        time.sleep(2)


def _gone(ctx, read) -> None:
    """read() polled until it answers ResourceNotFoundException, bounded by the time left."""
    left = ctx.time_left()
    end = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 5.0)))
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("resource still readable at the deadline after its delete")
        time.sleep(2)


def _delete_version(ctx, omics, wf_id: str, version: str) -> None:
    omics.delete_workflow_version(workflowId=wf_id, versionName=version)
    _gone(ctx, lambda: omics.get_workflow_version(workflowId=wf_id, versionName=version))


def _delete_workflow(ctx, omics, wf_id: str) -> None:
    omics.delete_workflow(id=wf_id)
    _gone(ctx, lambda: omics.get_workflow(id=wf_id))


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal call() draws; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
