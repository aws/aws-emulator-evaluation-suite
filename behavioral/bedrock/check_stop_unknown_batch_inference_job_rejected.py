"""stop-unknown-batch-inference-job-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-unknown-batch-inference-job-rejected"
GROUP = "not-found"
SERVICES = ["bedrock"]

_TAG = [{"key": "sim2real", "value": CHECK}]


def _rejection(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected but the call was accepted: {answer!r}")


def _drop_guardrail(bedrock, guardrail_id: str) -> None:
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopModelInvocationJob on a well-formed batch inference job ARN of the caller's account that
    names no job is refused with ResourceNotFoundException, as is GetModelInvocationJob on it.
    """
    bedrock = ctx.client("bedrock")
    label = ctx.unique_name("sim2real-batch-404-")
    guardrail = bedrock.create_guardrail(
        name=label,
        blockedInputMessaging="Input blocked.",
        blockedOutputsMessaging="Output blocked.",
        wordPolicyConfig={"wordsConfig": [{"text": "quarantine"}]},
        tags=_TAG,
    )
    ctx.on_cleanup(lambda gid=guardrail["guardrailId"]: _drop_guardrail(bedrock, gid))

    # The account and Region of a resource ARN are the ones Bedrock wrote into the caller's own
    # guardrail, so the job ARN differs from a resolvable one only in its resource part.
    partition, _, region, account = guardrail["guardrailArn"].split(":")[1:5]
    resolved = bedrock.get_guardrail(guardrailIdentifier=guardrail["guardrailArn"])
    assert resolved["guardrailId"] == guardrail["guardrailId"], (
        f"GetGuardrail by its ARN answered guardrail {resolved['guardrailId']!r}, "
        f"not the one just created"
    )

    job_id = uuid.uuid4().hex[:12]
    job_arn = f"arn:{partition}:bedrock:{region}:{account}:model-invocation-job/{job_id}"

    stopped = _rejection(lambda: bedrock.stop_model_invocation_job(jobIdentifier=job_arn))
    want = ("ResourceNotFoundException", "The provided batch inference job was not found.")
    assert stopped == want, f"stopping a job ARN that names no job gave {stopped!r}, expected {want!r}"

    read = _rejection(lambda: bedrock.get_model_invocation_job(jobIdentifier=job_arn))
    want = ("ResourceNotFoundException", "InvokeModel-Job not found.")
    assert read == want, f"reading the job ARN after the refused stop gave {read!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
