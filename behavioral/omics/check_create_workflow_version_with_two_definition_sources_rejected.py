"""create-workflow-version-with-two-definition-sources-rejected."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-version-with-two-definition-sources-rejected"
GROUP = "workflows"
SERVICES = ["omics"]

_WDL = """version 1.0

workflow version_source_probe {
  input {
    String tag = "v"
  }
  output {
    String label = tag + "-done"
  }
}
"""
_SETTLED = ("ACTIVE", "FAILED", "INACTIVE", "DELETED")
_WORKFLOW_ID = "[0-9]{1,18}"  # the model's WorkflowId: 1-18 digits
_TWO_SOURCES = (
    "A definition source is required. Provide either a definition URI, definition ZIP, or "
    "definition repository, and try again."
)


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


def _error(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; if it is accepted, raise naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _until_settled(ctx, read, label: str) -> dict:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    end = time.monotonic() + max(5.0, min(300.0, left - 90.0))
    while True:
        item = read()
        if item["status"] in _SETTLED:
            return item
        if time.monotonic() > end:
            raise AssertionError(f"{label} never settled; last status {item['status']!r}")
        time.sleep(2)


def _version_names(omics, wf_id: str) -> set[str]:
    pages = omics.get_paginator("list_workflow_versions").paginate(workflowId=wf_id)
    return {v["versionName"] for p in pages for v in p.get("items", [])}


def _remove(delete, read, label: str) -> None:
    """Delete, then read until the resource is not found or reads DELETED, for at most 40 s."""
    delete()
    end = time.monotonic() + 40
    while True:
        try:
            if read()["status"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{label} is still present 40 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkflowVersion refuses a version whose definition is sent both inline and by S3 URI and
    adds no version; the same version name with only the inline definition turns ACTIVE.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_CreateWorkflowVersion.html
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _WDL)
    archive = buf.getvalue()

    bucket = ctx.unique_name("sim2real-omics-versrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="wdl/version.zip", Body=archive)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="wdl/version.zip"),
                             "NoSuchBucket"))

    wf_id = omics.create_workflow(
        name=ctx.unique_name("sim2real-versrc-wf-"), engine="WDL", definitionZip=archive,
        requestId=ctx.unique_name("versrc-wf-"), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: _remove(
        lambda: omics.delete_workflow(id=wf_id), lambda: omics.get_workflow(id=wf_id),
        "the workflow"), "ResourceNotFoundException"))
    assert re.fullmatch(_WORKFLOW_ID, wf_id), f"CreateWorkflow returned id {wf_id!r}"
    wf = _until_settled(ctx, lambda: omics.get_workflow(id=wf_id), "the workflow")
    assert wf["status"] == "ACTIVE", f"the workflow settled {wf['status']!r}: {wf.get('statusMessage')!r}"

    version = "both-sources"
    ctx.on_cleanup(_teardown(lambda: _remove(
        lambda: omics.delete_workflow_version(workflowId=wf_id, versionName=version),
        lambda: omics.get_workflow_version(workflowId=wf_id, versionName=version),
        "the workflow version"), "ResourceNotFoundException"))
    refused = _error(lambda: omics.create_workflow_version(
        workflowId=wf_id, versionName=version, engine="WDL", definitionZip=archive,
        definitionUri=f"s3://{bucket}/wdl/version.zip",
        requestId=ctx.unique_name("versrc-both-"), tags={"sim2real": CHECK}))
    assert refused == ("ValidationException", _TWO_SOURCES), (
        f"a version with two definition sources was answered {refused!r}")

    missing = _error(lambda: omics.get_workflow_version(workflowId=wf_id, versionName=version))
    assert missing == ("ResourceNotFoundException",
                       f"Workflow {wf_id} with version name {version} not found"), (
        f"GetWorkflowVersion of the refused version answered {missing!r}")
    assert version not in _version_names(omics, wf_id), "the refused version is listed"

    omics.create_workflow_version(
        workflowId=wf_id, versionName=version, engine="WDL", definitionZip=archive,
        requestId=ctx.unique_name("versrc-zip-"), tags={"sim2real": CHECK})
    made = _until_settled(
        ctx, lambda: omics.get_workflow_version(workflowId=wf_id, versionName=version),
        "the inline-defined version")
    assert made["status"] == "ACTIVE", (
        f"the inline-defined version settled {made['status']!r}: {made.get('statusMessage')!r}")
    assert made["workflowId"] == wf_id, "the new version names a different workflow"

    left = ctx.time_left()
    end = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while version not in _version_names(omics, wf_id):
        if time.monotonic() > end:
            raise AssertionError("ListWorkflowVersions never listed the inline-defined version")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
