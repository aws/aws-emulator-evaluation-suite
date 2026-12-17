"""create-workflow-version-with-only-a-container-registry-map-rejected."""

from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-version-with-only-a-container-registry-map-rejected"
GROUP = "validation"
SERVICES = ["ecr", "omics"]

_SOURCE_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _definition(image: str) -> bytes:
    """A zipped one-task WDL workflow whose task runs ``image``."""
    wdl = (
        "version 1.0\n"
        "workflow marker {\n  call say\n}\n"
        "task say {\n  command <<<\n    echo marker\n  >>>\n"
        f"  runtime {{\n    docker: \"{image}\"\n    cpu: 1\n    memory: \"2 GiB\"\n  }}\n}}\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", wdl)
    return buf.getvalue()


def _await_status(read, wanted: str, what: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] == wanted:
            return got
        if got["status"] in ("FAILED", "INACTIVE", "DELETED"):
            raise AssertionError(f"{what} reached {got['status']!r}: {got.get('statusMessage')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} after {budget_s:.0f} s")
        time.sleep(2)


def _drop_workflow(omics, workflow_id: str) -> None:
    omics.delete_workflow(id=workflow_id)
    deadline = time.monotonic() + 120
    while True:
        try:
            status = omics.get_workflow(id=workflow_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still {status!r} 120 s after its delete")
        time.sleep(2)


def _drop_version(omics, workflow_id: str, version: str) -> None:
    omics.delete_workflow_version(workflowId=workflow_id, versionName=version)
    deadline = time.monotonic() + 120
    while True:
        try:
            status = omics.get_workflow_version(workflowId=workflow_id, versionName=version)[
                "status"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow version still {status!r} 120 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkflowVersion refuses a version that carries only a container registry map and no
    definition, and accepts the same map beside a definition, keeping its ECR destination.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/workflows-ecr.html
    """
    ecr = ctx.client("ecr")
    omics = ctx.client("omics")

    repo = ctx.unique_name("sim2real-xsvc-omicsmap-").lower()
    created_repo = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ecr.delete_repository(repositoryName=repo, force=True),
        "RepositoryNotFoundException",
    ))
    destination = f"{created_repo['repositoryUri']}:marker"
    registry_map = {"imageMappings": [
        {"sourceImage": _SOURCE_IMAGE, "destinationImage": destination}
    ]}

    workflow = omics.create_workflow(
        name=ctx.unique_name("sim2real-xsvc-wf-"), engine="WDL",
        definitionZip=_definition(_SOURCE_IMAGE), main="main.wdl",
        requestId=ctx.unique_name("sim2real-req-"),
        tags={"sim2real": CHECK},
    )
    workflow_id = workflow["id"]
    ctx.on_cleanup(_teardown(lambda: _drop_workflow(omics, workflow_id),
                             "ResourceNotFoundException"))
    _await_status(lambda: omics.get_workflow(id=workflow_id), "ACTIVE", "the workflow")

    bare = ctx.unique_name("bare-")
    refused = _refusal(lambda: omics.create_workflow_version(
        workflowId=workflow_id, versionName=bare, containerRegistryMap=registry_map,
        requestId=ctx.unique_name("sim2real-req-"),
    ))
    expected = (
        "ValidationException",
        "A definition source is required. Provide either a definition URI, definition ZIP, or "
        "definition repository, and try again.",
    )
    assert refused == expected, (
        f"a version with only a container registry map answered {refused!r}, expected {expected!r}"
    )

    def _version_names() -> set[str]:
        names = set()
        for page in omics.get_paginator("list_workflow_versions").paginate(
            workflowId=workflow_id
        ):
            names.update(v["versionName"] for v in page["items"])
        return names

    listed = _version_names()
    assert bare not in listed, f"the refused version is listed anyway: {sorted(listed)!r}"

    full = ctx.unique_name("full-")
    omics.create_workflow_version(
        workflowId=workflow_id, versionName=full, containerRegistryMap=registry_map,
        definitionZip=_definition(_SOURCE_IMAGE), main="main.wdl", engine="WDL",
        requestId=ctx.unique_name("sim2real-req-"), tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_version(omics, workflow_id, full),
                             "ResourceNotFoundException"))
    version = _await_status(
        lambda: omics.get_workflow_version(workflowId=workflow_id, versionName=full),
        "ACTIVE", "the version with a definition",
    )
    assert version.get("containerRegistryMap") == registry_map, (
        f"the accepted version reads back container registry map "
        f"{version.get('containerRegistryMap')!r}, expected {registry_map!r}"
    )
    deadline = time.monotonic() + 60
    while full not in (listed := _version_names()):
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted version is not listed: {sorted(listed)!r}")
        time.sleep(2)
    assert bare not in listed, f"the refused version is listed anyway: {sorted(listed)!r}"

    _drop_version(omics, workflow_id, full)
    _drop_workflow(omics, workflow_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
