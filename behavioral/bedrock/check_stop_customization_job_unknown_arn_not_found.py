"""stop-customization-job-unknown-arn-not-found."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-customization-job-unknown-arn-not-found"
GROUP = "model-customization"
SERVICES = ["bedrock"]

# A public foundation-model id, used only as the model segment of a job ARN.
_BASE_SEGMENT = "amazon.nova-micro-v1:0:128k"


def _refusal(fn):
    """(code, message) of the refused call; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _delete_policy(bedrock, policy_arn: str) -> None:
    delay = 2.0
    for attempt in range(10):
        try:
            bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Stopping a well-formed customization job ARN that names no job is not found, the same answer
    a read of that ARN gives, while a bare unknown job name is refused as an invalid identifier.
    """
    bedrock = ctx.client("bedrock")
    # Bedrock's own ARN for a resource the caller creates names the account that owns its jobs.
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-owner-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _delete_policy(bedrock, arn))
    partition, _, region, owner = policy_arn.split(":")[1:5]
    assert region == ctx.region, f"policy ARN names Region {region!r}, expected {ctx.region!r}"
    assert len(owner) == 12 and owner.isdigit(), f"policy ARN account segment is {owner!r}"

    job_name = ctx.unique_name("sim2real-nojob-")
    job_id = hashlib.sha256(job_name.encode()).hexdigest()[:12]
    job_arn = (
        f"arn:{partition}:bedrock:{region}:{owner}:model-customization-job/"
        f"{_BASE_SEGMENT}/{job_id}"
    )

    read = _refusal(lambda: bedrock.get_model_customization_job(jobIdentifier=job_arn))
    assert read == ("ResourceNotFoundException", "Model-Customization job not found."), (
        f"reading an unknown job ARN gave {read!r}"
    )

    stopped = _refusal(lambda: bedrock.stop_model_customization_job(jobIdentifier=job_arn))
    assert stopped == ("ResourceNotFoundException", "Model-Customization job not found."), (
        f"stopping an unknown job ARN gave {stopped!r}"
    )

    by_name = _refusal(lambda: bedrock.stop_model_customization_job(jobIdentifier=job_name))
    assert by_name == ("ValidationException", "The provided job identifier is invalid."), (
        f"stopping an unknown job name gave {by_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
