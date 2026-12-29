"""create-workflow-with-zip-and-s3-definition-rejected."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-with-zip-and-s3-definition-rejected"
GROUP = "workflows"
SERVICES = ["omics"]

# A one-step WDL definition with no task call, so the workflow never needs a container image.
_DEFINITION = """version 1.0

workflow two_source_probe {
  input {
    Int width = 3
  }
  output {
    Int doubled = width * 2
  }
}
"""
_SETTLED = ("ACTIVE", "FAILED", "INACTIVE", "DELETED")
_WORKFLOW_ID = "[0-9]{1,18}"  # the model's WorkflowId: 1-18 digits
_EXPECTED_MESSAGE = (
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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an accepted call raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 60.0))


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _DEFINITION)
    return buf.getvalue()


def _workflows_named(omics, name: str) -> list[str]:
    """Ids of every workflow ListWorkflows returns for ``name``, paging to the end."""
    ids = []
    for page in omics.get_paginator("list_workflows").paginate(name=name, type="PRIVATE"):
        ids += [w["id"] for w in page.get("items", []) if w.get("name") == name]
    return ids


def _drop_workflow(omics, wf_id: str) -> None:
    omics.delete_workflow(id=wf_id)
    end = time.monotonic() + 40
    while True:
        try:
            status = omics.get_workflow(id=wf_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > end:
            raise AssertionError(f"workflow still {status!r} 40 s after DeleteWorkflow")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkflow refuses a request naming its definition both inline and by S3 URI and creates
    nothing under that name; the same request with only the S3 URI creates a workflow that turns ACTIVE.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/create-private-workflow.html
    """
    s3 = ctx.client("s3")
    omics = ctx.client("omics")

    bucket = ctx.unique_name("sim2real-omics-twosrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    archive = _zip_bytes()
    key = "definitions/two-source.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=archive)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    uri = f"s3://{bucket}/{key}"

    name = ctx.unique_name("sim2real-twosrc-wf-")
    # Registered before the refused call, so an unexpected acceptance is still removed.
    ctx.on_cleanup(lambda: [_drop_workflow(omics, i) for i in _workflows_named(omics, name)])
    got = _refused(lambda: omics.create_workflow(
        name=name, engine="WDL", definitionZip=archive, definitionUri=uri,
        requestId=ctx.unique_name("twosrc-both-"), tags={"sim2real": CHECK}))
    assert got == ("ValidationException", _EXPECTED_MESSAGE), (
        f"CreateWorkflow with two definition sources answered {got!r}")

    stray = _workflows_named(omics, name)
    assert stray == [], f"the refused request left {len(stray)} workflow(s) under its name"

    wf_id = omics.create_workflow(
        name=name, engine="WDL", definitionUri=uri,
        requestId=ctx.unique_name("twosrc-uri-"), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_workflow(omics, wf_id))
    assert re.fullmatch(_WORKFLOW_ID, wf_id), f"CreateWorkflow returned id {wf_id!r}"

    end = _deadline(ctx, 300.0)
    while True:
        wf = omics.get_workflow(id=wf_id)
        if wf["status"] in _SETTLED:
            break
        if time.monotonic() > end:
            raise AssertionError(f"the S3-defined workflow is still {wf['status']!r}")
        time.sleep(2)
    assert wf["status"] == "ACTIVE", (
        f"the S3-defined workflow settled {wf['status']!r}: {wf.get('statusMessage')!r}")
    assert wf["name"] == name, "GetWorkflow names the workflow differently from its create request"
    assert wf["engine"] == "WDL", f"the workflow reports engine {wf['engine']!r}"

    end = _deadline(ctx, 60.0)
    while True:
        listed = _workflows_named(omics, name)
        if listed:
            break
        if time.monotonic() > end:
            raise AssertionError("ListWorkflows never returned the workflow created from S3")
        time.sleep(2)
    assert listed == [wf_id], f"ListWorkflows holds {len(listed)} workflow(s) under the name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
