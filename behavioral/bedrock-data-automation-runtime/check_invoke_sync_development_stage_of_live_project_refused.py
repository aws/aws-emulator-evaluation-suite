"""invoke-sync-development-stage-of-live-project-refused."""
from __future__ import annotations

import json
import re
import struct
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-sync-development-stage-of-live-project-refused"
GROUP = "error-semantics"
SERVICES = ["bedrock-data-automation-runtime"]

_MISSING_STAGE_MESSAGE = (
    "Data automation project does not exist, please verify the ARN and try again."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the stage to be refused, the call answered: {answer!r}")


def _grid_png(side: int, cell: int) -> bytes:
    """An RGB PNG checkerboard of ``cell``-pixel squares."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    ink, paper = bytes((90, 20, 20)), bytes((250, 245, 220))
    raw = bytearray()
    for y in range(side):
        raw.append(0)
        for x in range(side):
            raw += ink if ((x // cell) + (y // cell)) % 2 else paper
    header = struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(raw)))
        + chunk(b"IEND", b"")
    )


def _project_status(ctrl, arn: str, budget_s: float) -> str:
    """The project's status once it is no longer IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ctrl.get_data_automation_project(projectArn=arn)["project"]["status"]
        if status != "IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"project still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeDataAutomation on a LIVE-only project refuses stage DEVELOPMENT with
    AccessDeniedException (HTTP 400) as an unknown project, while stage LIVE returns one segment
    whose standard output describes the submitted image; the project stays LIVE.
    """
    bda = ctx.client("bedrock-data-automation-runtime")
    ctrl = ctx.client("bedrock-data-automation")
    profile_arn = (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:data-automation-profile/us.data-automation-v1"
    )

    name = ctx.unique_name("sim2real-bda-stage-").replace("_", "-")[:100]
    project_arn = ctrl.create_data_automation_project(
        projectName=name,
        projectStage="LIVE",
        projectType="SYNC",
        standardOutputConfiguration={
            "image": {
                "extraction": {
                    "category": {"state": "ENABLED", "types": ["TEXT_DETECTION"]},
                    "boundingBox": {"state": "DISABLED"},
                },
                "generativeField": {"state": "DISABLED"},
            }
        },
        tags=[{"key": "sim2real", "value": CHECK}],
    )["projectArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=project_arn: ctrl.delete_data_automation_project(projectArn=a),
            "ResourceNotFoundException",
        )
    )
    project_pattern = (
        rf"arn:aws:bedrock:{re.escape(ctx.region)}:{ctx.account}"
        r":data-automation-project/[a-zA-Z0-9-]{12,36}"
    )
    assert re.fullmatch(project_pattern, project_arn), (
        f"the created project's ARN has an unexpected form: {project_arn!r}"
    )
    left = ctx.time_left()
    budget_s = 120.0 if left is None else max(5.0, min(120.0, left - 120.0))
    status = _project_status(ctrl, project_arn, budget_s)
    assert status == "COMPLETED", f"project settled as {status!r}, expected 'COMPLETED'"

    side = 80
    image = _grid_png(side, 10)

    def analyze(stage: str):
        return bda.invoke_data_automation(
            inputConfiguration={"bytes": image},
            dataAutomationProfileArn=profile_arn,
            dataAutomationConfiguration={"dataAutomationProjectArn": project_arn, "stage": stage},
        )

    refusal = _refused(lambda: analyze("DEVELOPMENT"))
    assert refusal == ("AccessDeniedException", _MISSING_STAGE_MESSAGE, 400), (
        f"stage DEVELOPMENT of a LIVE-only project answered {refusal!r}"
    )

    analyzed = analyze("LIVE")
    assert analyzed.get("semanticModality") == "IMAGE", (
        f"stage LIVE should analyze the image as IMAGE, got {analyzed.get('semanticModality')!r}"
    )
    segments = analyzed.get("outputSegments", [])
    assert len(segments) == 1, f"one image should yield one output segment, got {segments!r}"
    segment = segments[0]
    assert "customOutput" not in segment, (
        f"a project with no blueprint returned a custom output: {segment!r}"
    )
    standard = json.loads(segment["standardOutput"])
    metadata = standard.get("metadata", {})
    described = (
        metadata.get("semantic_modality"),
        metadata.get("image_width_pixels"),
        metadata.get("image_height_pixels"),
    )
    assert described == ("IMAGE", side, side), (
        f"the standard output should describe the {side}x{side} image, its metadata reads "
        f"{metadata!r}"
    )

    stage = ctrl.get_data_automation_project(projectArn=project_arn)["project"]["projectStage"]
    assert stage == "LIVE", f"the project reads back at stage {stage!r}, expected 'LIVE'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
