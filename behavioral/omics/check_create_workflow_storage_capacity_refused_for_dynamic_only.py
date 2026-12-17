"""create-workflow-storage-capacity-refused-for-dynamic-only."""
from __future__ import annotations

import io
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-storage-capacity-refused-for-dynamic-only"
GROUP = "validation"
SERVICES = ["omics"]

_WDL = """version 1.0

workflow greet_once {
  call greet
  output { String said = greet.said }
}

task greet {
  command <<<
    echo "storage default probe"
  >>>
  runtime {
    cpu: 1
    memory: "2 GiB"
  }
  output { String said = read_string(stdout()) }
}
"""


def _definition() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("main.wdl", _WDL)
    return out.getvalue()


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(10.0, min(cap_s, left - 20.0)))


def _delete_workflow(ctx, omics, wf_id: str) -> None:
    """Delete the workflow and poll until it reads as not found."""
    try:
        omics.delete_workflow(id=wf_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = _deadline(ctx, 120.0)
    while True:
        try:
            omics.get_workflow(id=wf_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the workflow still reads back after its delete")
        time.sleep(2)


def _settled(ctx, omics, wf_id: str) -> dict:
    """GetWorkflow polled until the workflow is ACTIVE; FAILED or the deadline raises."""
    end = _deadline(ctx, 180.0)
    while True:
        got = omics.get_workflow(id=wf_id)
        if got["status"] == "ACTIVE":
            return got
        if got["status"] == "FAILED":
            raise AssertionError(f"the workflow reached FAILED: {got.get('statusMessage')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"the workflow is still {got['status']!r} at the deadline")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create(ctx, omics, name: str, **storage) -> str:
    made = omics.create_workflow(
        name=name, engine="WDL", definitionZip=_definition(), requestId=str(uuid.uuid4()),
        tags={"sim2real": CHECK}, **storage,
    )
    ctx.on_cleanup(lambda w=made["id"]: _delete_workflow(ctx, omics, w))
    return made["id"]


def _named(omics, name: str) -> list[str]:
    pages = omics.get_paginator("list_workflows").paginate(name=name)
    return [item["id"] for page in pages for item in page["items"] if item["name"] == name]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateWorkflow refuses a storage capacity on DYNAMIC run storage, accepts DYNAMIC without
    one, and accepts STATIC without one, leaving the capacity unset for the run to default.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/workflow-defn-packaging.html
    """
    omics = ctx.client("omics")

    static_name = ctx.unique_name("sim2real-behav-static-")
    static_id = _create(ctx, omics, static_name, storageType="STATIC")
    static = _settled(ctx, omics, static_id)
    shape = (static["storageType"], static.get("storageCapacity"))
    assert shape == ("STATIC", None), f"a STATIC workflow made without a capacity reads {shape!r}"

    refused_name = ctx.unique_name("sim2real-behav-dyncap-")
    got = _refusal(lambda: omics.create_workflow(
        name=refused_name, engine="WDL", definitionZip=_definition(), storageType="DYNAMIC",
        storageCapacity=1200, requestId=str(uuid.uuid4()), tags={"sim2real": CHECK}))
    expected = ("ValidationException", "You cannot set the storage capacity for workflows that use "
                "DYNAMIC run storage type. The system automatically adjusts the storage size as "
                "required during the run.")
    assert got == expected, f"DYNAMIC storage with a capacity drew {got!r}, expected {expected!r}"
    listed = _named(omics, refused_name)
    assert listed == [], f"the refused workflow is listed anyway: {len(listed)} match(es)"

    dynamic_id = _create(ctx, omics, refused_name, storageType="DYNAMIC")
    dynamic = _settled(ctx, omics, dynamic_id)
    shape = (dynamic["storageType"], dynamic.get("storageCapacity"))
    assert shape == ("DYNAMIC", None), f"the same request without the capacity reads {shape!r}"
    listed = _named(omics, refused_name)
    assert listed == [dynamic_id], f"ListWorkflows by the name shows {len(listed)} workflow(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
