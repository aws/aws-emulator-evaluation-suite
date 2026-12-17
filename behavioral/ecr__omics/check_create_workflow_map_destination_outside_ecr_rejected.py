"""create-workflow-map-destination-outside-ecr-rejected."""
from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-map-destination-outside-ecr-rejected"
GROUP = "container-registry-map"
SERVICES = ["ecr", "omics"]

_SOURCE_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023-minimal"
_FORMAT = "<account-id>.dkr.ecr.<region>.amazonaws.com/<repository>[:<tag>][@<digest-algorithm>:<digest>]"

_WDL = """version 1.0

workflow badmap {
  call hello
}

task hello {
  command <<<
    echo hello
  >>>
  runtime {
    docker: "%s"
    cpu: 1
    memory: "2 GiB"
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


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` was refused with; an acceptance raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _until(read, exits, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value in exits:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {budget_s:.0f}s; waiting for {exits!r}")
        time.sleep(2)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _WDL)
    return buf.getvalue()


def _delete_workflow(omics, wf_id: str):
    def drop() -> None:
        omics.delete_workflow(id=wf_id)
        _until(lambda: _state(omics, wf_id), ("ABSENT", "DELETED"), 120)

    return _gone_ok(drop, "ResourceNotFoundException")


def _state(omics, wf_id: str) -> str:
    try:
        return omics.get_workflow(id=wf_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _named(omics, name: str) -> list[str]:
    pages = omics.get_paginator("list_workflows").paginate(name=name)
    return [w["id"] for p in pages for w in p["items"] if w.get("name") == name]


def _create(ctx, omics, name: str, destination: str) -> dict:
    return omics.create_workflow(
        name=name, engine="WDL", definitionZip=_zip(),
        containerRegistryMap={"imageMappings": [{"sourceImage": _SOURCE_IMAGE, "destinationImage": destination}]},
        requestId=ctx.unique_name(), tags={"check": "badmap"},
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkflow refuses an image mapping whose destination is a public registry image URI, not
    a private ECR one, and creates nothing; the same request naming the check's own repository URI
    becomes ACTIVE.
    """
    ecr = ctx.client("ecr")
    omics = ctx.client("omics")

    repo = ctx.unique_name().lower()
    repo_uri = ecr.create_repository(repositoryName=repo,
                                     tags=[{"Key": "check", "Value": "badmap"}])["repository"]["repositoryUri"]
    ctx.on_cleanup(_gone_ok(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                            "RepositoryNotFoundException"))
    good = f"{repo_uri}:task"

    control = _create(ctx, omics, ctx.unique_name(), good)
    ctx.on_cleanup(_delete_workflow(omics, control["id"]))
    status = _until(lambda: _state(omics, control["id"]), ("ACTIVE", "FAILED"), 300)
    assert status == "ACTIVE", f"the control workflow ended {status!r}, expected ACTIVE"

    name = ctx.unique_name()
    bad = _SOURCE_IMAGE
    got = _refused(lambda: _create(ctx, omics, name, bad))
    expected = ("ValidationException",
                f"Invalid ECR URI format for destination image in {_SOURCE_IMAGE} mapping: '{bad}'. "
                f"Destination image must be in the format: '{_FORMAT}'")
    assert got == expected, f"a public registry destination got {got!r}, expected {expected!r}"
    leaked = _named(omics, name)
    assert leaked == [], f"the refused request still created workflows {leaked!r}"

    fixed = _create(ctx, omics, name, good)
    ctx.on_cleanup(_delete_workflow(omics, fixed["id"]))
    status = _until(lambda: _state(omics, fixed["id"]), ("ACTIVE", "FAILED"), 300)
    assert status == "ACTIVE", f"the corrected workflow ended {status!r}, expected ACTIVE"
    mapped = omics.get_workflow(id=fixed["id"]).get("containerRegistryMap")
    want = {"imageMappings": [{"sourceImage": _SOURCE_IMAGE, "destinationImage": good}]}
    assert mapped == want, f"the corrected workflow's map read {mapped!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
