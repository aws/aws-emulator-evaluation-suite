"""ingested-source-document-returned-with-fidelity-report."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingested-source-document-returned-with-fidelity-report"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

_RULES_TEXT = (
    "Library loan rules.\n"
    "A member with an overdue item may not borrow another item.\n"
    "A reference book may never leave the reading room.\n"
    "A member under 12 years old needs a guardian signature to borrow a film.\n"
).encode("utf-8")

_ENDED = ("COMPLETED", "FAILED", "CANCELLED")


def _left(ctx, reserve_s: float) -> float:
    remaining = ctx.time_left()
    return (1500.0 if remaining is None else remaining) - reserve_s


def _workflow(bedrock, arn, wid):
    return bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=wid)


def _until_ended(ctx, bedrock, arn, wid, reserve_s):
    """Poll the build workflow until it ends, within the time the check has left."""
    deadline = time.monotonic() + _left(ctx, reserve_s)
    while True:
        seen = _workflow(bedrock, arn, wid)
        if seen["status"] in _ENDED:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {seen['status']!r} when the check ran out of time")
        time.sleep(2)


def _settle(ctx, bedrock, arn, wid):
    """Cancel the build if it still runs and wait for it to end, so its policy can go."""
    if _workflow(bedrock, arn, wid)["status"] not in _ENDED:
        bedrock.cancel_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=wid)
    _until_ended(ctx, bedrock, arn, wid, 5.0)


def _missing_ok(undo):
    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_it


def _asset(bedrock, arn, wid, kind, **extra):
    got = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=wid, assetType=kind, **extra
    )
    return got["buildWorkflowAssets"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After an ingest build, the SOURCE_DOCUMENT asset returns the exact bytes sent with their
    SHA-256, and the FIDELITY_REPORT asset grounds its report in that same document.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetAutomatedReasoningPolicyBuildWorkflowResultAssets.html
    """
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arsrc-"),
        description="library loan rules",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_missing_ok(lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)))

    doc_name = "library-loans.txt"
    document = {
        "document": _RULES_TEXT,
        "documentContentType": "txt",
        "documentName": doc_name,
        "documentDescription": "Loan rules for a public library.",
    }
    wid = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={"workflowContent": {"documents": [document]}},
    )["buildWorkflowId"]
    ctx.on_cleanup(_missing_ok(lambda: _settle(ctx, bedrock, arn, wid)))

    ended = _until_ended(ctx, bedrock, arn, wid, 300.0)
    assert ended["status"] == "COMPLETED", f"ingest build ended {ended['status']!r}"

    entries = _asset(bedrock, arn, wid, "ASSET_MANIFEST")["assetManifest"]["entries"]
    kinds = sorted(e["assetType"] for e in entries)
    sources = [e for e in entries if e["assetType"] == "SOURCE_DOCUMENT"]
    assert len(sources) == 1, f"ingest manifest lists {kinds!r}; expected one SOURCE_DOCUMENT entry"

    want_hash = hashlib.sha256(_RULES_TEXT).hexdigest()
    src = _asset(bedrock, arn, wid, "SOURCE_DOCUMENT", assetId=sources[0]["assetId"])["document"]
    assert src["document"] == _RULES_TEXT, f"source document came back as {src['document'][:80]!r}"
    assert src["documentHash"] == want_hash, f"source hash {src['documentHash']!r}, expected {want_hash!r}"
    assert (src["documentName"], src["documentContentType"]) == (doc_name, "txt"), (
        f"source named {src['documentName']!r} of type {src['documentContentType']!r}"
    )

    fid = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn,
        buildWorkflowType="GENERATE_FIDELITY_REPORT",
        sourceContent={
            "policyDefinition": _asset(bedrock, arn, wid, "POLICY_DEFINITION")["policyDefinition"],
            "workflowContent": {"generateFidelityReportContent": {"documents": [document]}},
        },
    )["buildWorkflowId"]
    ctx.on_cleanup(_missing_ok(lambda: _settle(ctx, bedrock, arn, fid)))
    ended = _until_ended(ctx, bedrock, arn, fid, 60.0)
    assert ended["status"] == "COMPLETED", f"fidelity report build ended {ended['status']!r}"

    kinds = sorted(e["assetType"] for e in _asset(bedrock, arn, fid, "ASSET_MANIFEST")["assetManifest"]["entries"])
    assert "FIDELITY_REPORT" in kinds, f"fidelity build manifest lists {kinds!r}; expected FIDELITY_REPORT"
    report = _asset(bedrock, arn, fid, "FIDELITY_REPORT")["fidelityReport"]
    grounded = [(d["documentName"], d["documentHash"]) for d in report["documentSources"]]
    assert grounded == [(doc_name, want_hash)], f"fidelity report cites {grounded!r}"
    for score in ("coverageScore", "accuracyScore"):
        assert 0.0 <= report[score] <= 1.0, f"{score} is {report[score]!r}, outside 0..1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
