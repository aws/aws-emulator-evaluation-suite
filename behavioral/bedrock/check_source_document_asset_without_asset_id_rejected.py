"""source-document-asset-without-asset-id-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-document-asset-without-asset-id-rejected"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

_DOC_NAME = "greenhouse-watering.txt"
_DOC_TEXT = (
    b"Greenhouse Watering Rules\n\n"
    b"1. A seedling tray is watered every day.\n"
    b"2. A mature plant is watered only when its soil moisture reading is below 30 percent.\n"
    b"3. No plant is watered while the greenhouse temperature is above 35 degrees Celsius.\n"
)
_FINISHED = ("COMPLETED", "FAILED", "CANCELLED")
_WORKFLOW_ID = re.compile(r"[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}")
_ASSET_ID = re.compile(r"[0-9a-fA-F-]{1,36}")


def _teardown(undo, *not_found):
    """A cleanup whose failed delete raises; only the named codes mean already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_finished(bedrock, arn, workflow_id, ctx):
    """Poll the build workflow until it reaches a terminal status, inside the check's time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (1500.0 if left is None else left) - 90.0)
    while True:
        seen = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=arn, buildWorkflowId=workflow_id
        )
        if seen["status"] in _FINISHED:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow stayed {seen['status']!r} past the check's time")
        time.sleep(2)


def _remove_workflow(bedrock, arn, workflow_id, ctx):
    """Delete the build workflow once it has settled, at its current updatedAt."""
    settled = _until_finished(bedrock, arn, workflow_id, ctx)
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowId=workflow_id, lastUpdatedAt=settled["updatedAt"]
    )


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A SOURCE_DOCUMENT result asset is refused without an assetId, and with the id the asset
    manifest lists it returns the very bytes, name and SHA-256 of the document that was ingested.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    bedrock = ctx.client("bedrock")
    policy = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arsrcdoc-"),
        description="sim2real source document asset retrieval",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    arn = policy["policyArn"]
    arn_shape = (
        rf"arn:aws(-[a-z-]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}"
        r":automated-reasoning-policy/[a-z0-9]{12}"
    )
    assert isinstance(arn, str) and re.fullmatch(arn_shape, arn), (
        f"the created policy ARN ({len(str(arn))} chars) is not an unversioned policy ARN "
        "in this account and Region"
    )
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True),
        "ResourceNotFoundException",
    ))

    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={"workflowContent": {"documents": [{
            "document": _DOC_TEXT,
            "documentContentType": "txt",
            "documentName": _DOC_NAME,
            "documentDescription": "When greenhouse plants are watered.",
        }]}},
    )
    workflow_id = started["buildWorkflowId"]
    assert isinstance(workflow_id, str) and _WORKFLOW_ID.fullmatch(workflow_id), (
        f"buildWorkflowId ({len(str(workflow_id))} chars) is not a version-4 UUID"
    )
    ctx.on_cleanup(_teardown(
        lambda: _remove_workflow(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"
    ))

    final = _until_finished(bedrock, arn, workflow_id, ctx)
    assert final["status"] == "COMPLETED", f"the ingest build ended {final['status']!r}, not COMPLETED"

    manifest = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType="ASSET_MANIFEST"
    )["buildWorkflowAssets"]["assetManifest"]["entries"]
    sources = [e for e in manifest if e["assetType"] == "SOURCE_DOCUMENT"]
    assert len(sources) == 1, (
        f"one document was ingested but the manifest lists {len(sources)} SOURCE_DOCUMENT entries: "
        f"{sorted(e['assetType'] for e in manifest)!r}"
    )
    asset_id = sources[0].get("assetId")
    assert isinstance(asset_id, str) and _ASSET_ID.fullmatch(asset_id), (
        f"the SOURCE_DOCUMENT manifest entry's assetId is not 1-36 hex digits and hyphens: "
        f"{type(asset_id).__name__} of {len(str(asset_id))} chars, keys {sorted(sources[0])!r}"
    )

    got = _refusal(lambda: bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType="SOURCE_DOCUMENT"
    ))
    assert got == (
        "ValidationException", "Invalid request. assetId must be specified for SOURCE_DOCUMENT asset type."
    ), (
        f"reading SOURCE_DOCUMENT without an assetId answered {got!r}"
    )

    fetched = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType="SOURCE_DOCUMENT", assetId=asset_id
    )
    assert fetched["buildWorkflowId"] == workflow_id, (
        f"the asset answer names another workflow ({len(fetched['buildWorkflowId'])} chars)"
    )
    document = fetched["buildWorkflowAssets"]["document"]
    assert document["document"] == _DOC_TEXT, (
        f"the returned document has {len(document['document'])} bytes, not the "
        f"{len(_DOC_TEXT)} ingested: {document['document'][:80]!r}"
    )
    assert document["documentName"] == _DOC_NAME, f"documentName {document['documentName']!r}"
    assert document["documentContentType"] == "txt", (
        f"documentContentType {document['documentContentType']!r}, expected 'txt'"
    )
    want_hash = hashlib.sha256(_DOC_TEXT).hexdigest()
    assert document["documentHash"].lower() == want_hash, (
        f"documentHash {document['documentHash']!r} is not the SHA-256 {want_hash!r} of the bytes sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
