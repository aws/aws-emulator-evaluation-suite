"""cancel-inference-job-of-another-membership-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-inference-job-of-another-membership-rejected"
GROUP = "membership-scoping"
SERVICES = ["cleanroomsml"]


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _own_membership(ctx, cr, label: str) -> str:
    """A collaboration whose only member is this account, and that member's membership id."""
    collab_id = cr.create_collaboration(
        name=ctx.unique_name(f"sim2real-crml-{label}-"),
        description="sim2real inference job scoping",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName=label,
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_teardown(
        lambda cid=collab_id: cr.delete_collaboration(collaborationIdentifier=cid),
        "ResourceNotFoundException",
    ))
    assert _UUID.fullmatch(collab_id), f"collaboration id is not a lowercase UUID: {collab_id!r}"
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    assert _UUID.fullmatch(membership_id), f"membership id is not a lowercase UUID: {membership_id!r}"
    return membership_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cancelling an inference job through a membership that does not own its ARN fails validation,
    while the same job id under the caller's own membership is simply not found.
    """
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    home = _own_membership(ctx, cr, "home")
    away = _own_membership(ctx, cr, "away")
    job_id = str(uuid.uuid4())
    prefix = f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership"
    home_arn = f"{prefix}/{home}/trained-model-inference-job/{job_id}"
    away_arn = f"{prefix}/{away}/trained-model-inference-job/{job_id}"

    listed = crml.list_trained_model_inference_jobs(membershipIdentifier=home)
    assert listed["trainedModelInferenceJobs"] == [], (
        f"expected a new membership to list no inference jobs, got {listed['trainedModelInferenceJobs']!r}"
    )

    control = _refusal(lambda: crml.cancel_trained_model_inference_job(
        membershipIdentifier=home, trainedModelInferenceJobArn=home_arn))
    assert control == (
        "ResourceNotFoundException",
        f"Trained Model Inference Job: {home_arn} does not exist.",
    ), f"cancelling an unknown job under its own membership answered {control!r}"

    refused = _refusal(lambda: crml.cancel_trained_model_inference_job(
        membershipIdentifier=home, trainedModelInferenceJobArn=away_arn))
    assert refused == (
        "ValidationException",
        f"Resource {away_arn} must belong to membership Id {home}.",
    ), f"cancelling a job ARN of another membership answered {refused!r}"

    reverse = _refusal(lambda: crml.cancel_trained_model_inference_job(
        membershipIdentifier=away, trainedModelInferenceJobArn=home_arn))
    assert reverse == (
        "ValidationException",
        f"Resource {home_arn} must belong to membership Id {away}.",
    ), f"cancelling the home job ARN through the other membership answered {reverse!r}"

    for mid in (home, away):
        after = crml.list_trained_model_inference_jobs(membershipIdentifier=mid)
        assert after["trainedModelInferenceJobs"] == [], (
            "the refused cancels must create no inference job under either membership, got "
            f"{after['trainedModelInferenceJobs']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
