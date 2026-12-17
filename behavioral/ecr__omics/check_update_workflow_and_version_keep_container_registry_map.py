"""update-workflow-and-version-keep-container-registry-map."""
from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-workflow-and-version-keep-container-registry-map"
GROUP = "container-registry-map"
SERVICES = ["ecr", "omics"]

_SOURCE_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023-minimal"

_WDL = """version 1.0

workflow mapkeep {
  call show
  output {
    String shown = show.text
  }
}

task show {
  command <<<
    echo kept
  >>>
  runtime {
    docker: "%s"
    cpu: 1
    memory: "2 GiB"
  }
  output {
    String text = read_string(stdout())
  }
}
""" % _SOURCE_IMAGE


def _gone_ok(undo, *codes: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return wrapped


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _WDL)
    return buf.getvalue()


def _until(read, exits, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value in exits:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {budget_s:.0f}s; waiting for {exits!r}")
        time.sleep(2)


def _map(uri: str) -> dict:
    return {"imageMappings": [{"sourceImage": _SOURCE_IMAGE, "destinationImage": uri}]}


def _drop_workflow(omics, wf_id: str):
    def drop() -> None:
        for attempt in range(8):
            try:
                omics.delete_workflow(id=wf_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 20))

    return drop


def _drop_version(omics, wf_id: str, version: str):
    def drop() -> None:
        omics.delete_workflow_version(workflowId=wf_id, versionName=version)
        _until(lambda: _version_state(omics, wf_id, version), ("ABSENT",), 120)

    return _gone_ok(drop, "ResourceNotFoundException")


def _version_state(omics, wf_id: str, version: str) -> str:
    try:
        return omics.get_workflow_version(workflowId=wf_id, versionName=version)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateWorkflow and UpdateWorkflowVersion change the description they are sent and leave each
    container registry map exactly as it was at creation, still naming the repository's own URI.
    """
    ecr = ctx.client("ecr")
    omics = ctx.client("omics")

    repo = ctx.unique_name().lower()
    repo_uri = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "check", "Value": "mapkeep"}]
    )["repository"]["repositoryUri"]
    ctx.on_cleanup(_gone_ok(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                            "RepositoryNotFoundException"))
    listed = ecr.describe_repositories(repositoryNames=[repo])["repositories"]
    assert [r["repositoryUri"] for r in listed] == [repo_uri], f"the repository read back as {listed!r}"

    wf_map = _map(f"{repo_uri}:workflow")
    ver_map = _map(f"{repo_uri}:version")

    wf_id = omics.create_workflow(
        name=ctx.unique_name(),
        engine="WDL",
        definitionZip=_zip(),
        containerRegistryMap=wf_map,
        requestId=ctx.unique_name(),
        tags={"check": "mapkeep"},
    )["id"]
    ctx.on_cleanup(_drop_workflow(omics, wf_id))
    status = _until(lambda: omics.get_workflow(id=wf_id)["status"], ("ACTIVE", "FAILED"), 300)
    assert status == "ACTIVE", f"the workflow ended {status!r}, expected ACTIVE"

    version = "v-alt"
    omics.create_workflow_version(
        workflowId=wf_id,
        versionName=version,
        definitionZip=_zip(),
        engine="WDL",
        containerRegistryMap=ver_map,
        requestId=ctx.unique_name(),
        tags={"check": "mapkeep"},
    )
    ctx.on_cleanup(_drop_version(omics, wf_id, version))
    status = _until(lambda: _version_state(omics, wf_id, version), ("ACTIVE", "FAILED"), 300)
    assert status == "ACTIVE", f"the workflow version ended {status!r}, expected ACTIVE"

    before_wf = omics.get_workflow(id=wf_id).get("containerRegistryMap")
    before_ver = omics.get_workflow_version(workflowId=wf_id, versionName=version).get("containerRegistryMap")
    assert before_wf == wf_map, f"the workflow's map read back as {before_wf!r}, expected {wf_map!r}"
    assert before_ver == ver_map, f"the version's map read back as {before_ver!r}, expected {ver_map!r}"

    omics.update_workflow(id=wf_id, description="map kept after update")
    omics.update_workflow_version(workflowId=wf_id, versionName=version,
                                  description="version map kept after update")

    wf = _until(lambda: omics.get_workflow(id=wf_id).get("description"),
                ("map kept after update",), 60)
    assert wf == "map kept after update", f"the workflow description read {wf!r}"
    ver = _until(lambda: omics.get_workflow_version(workflowId=wf_id, versionName=version).get("description"),
                 ("version map kept after update",), 60)
    assert ver == "version map kept after update", f"the version description read {ver!r}"

    after_wf = omics.get_workflow(id=wf_id).get("containerRegistryMap")
    after_ver = omics.get_workflow_version(workflowId=wf_id, versionName=version).get("containerRegistryMap")
    assert after_wf == wf_map, f"after UpdateWorkflow the workflow's map read {after_wf!r}, expected {wf_map!r}"
    assert after_ver == ver_map, f"after UpdateWorkflowVersion the version's map read {after_ver!r}, expected {ver_map!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
