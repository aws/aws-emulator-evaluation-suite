"""inference-recommender-default-job-refused-for-model-never-created."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inference-recommender-default-job-refused-for-model-never-created"
GROUP = "inference-recommender"
SERVICES = ["sagemaker"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_POLICY_NAME = "describe-candidate-model"
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/[A-Za-z0-9+=,.@_-]+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Default recommendation job naming a model the account never created is refused at create,
    and the refused job name then neither describes, lists its steps nor appears in a listing.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_CreateInferenceRecommendationsJob.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")
    role_name = ctx.unique_name("sim2real-behav-recrole-")
    job_name = ctx.unique_name("sim2real-behav-recjob-")
    model_name = ctx.unique_name("sim2real-behav-nomodel-")

    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real role that may read one named model",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Arn"]
    assert _ROLE_ARN.match(role_arn), f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    partition = role_arn.split(":")[1]
    model_arn = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:model/{model_name}"

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=_POLICY_NAME,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "sagemaker:DescribeModel", "Resource": model_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME),
            "NoSuchEntity",
        )
    )
    # A refused create starts nothing; this stop only matters if the create was wrongly accepted.
    ctx.on_cleanup(
        _teardown(lambda: sm.stop_inference_recommendations_job(JobName=job_name), "ResourceNotFound")
    )

    def create():
        return sm.create_inference_recommendations_job(
            JobName=job_name,
            JobType="Default",
            RoleArn=role_arn,
            InputConfig={"ModelName": model_name},
        )

    model_missing = f'Could not find model "{model_name}"'
    # A freshly created role and its policy take a while to be assumable; wait through that only.
    code, message = _refusal(create)
    for attempt in range(8):
        if model_missing in message:
            break
        left = ctx.time_left()
        if left is not None and left < 60:
            break
        time.sleep(min(2 ** attempt, 20))
        code, message = _refusal(create)

    # The refusal ends in a per-call service trailer after " (Service: "; only the text before it is graded.
    reason = message.partition(" (Service: ")[0]
    assert (code, reason) == (
        "ValidationException",
        "Failed to describe model due to validation failure with following error: "
        f"{model_missing}.",
    ), f"CreateInferenceRecommendationsJob for a model never created was refused with {code!r}: {message!r}"

    # Both reads name the job and then the caller's account; the account is left ungraded.
    code, message = _refusal(lambda: sm.describe_inference_recommendations_job(JobName=job_name))
    assert code == "ResourceNotFound", f"the refused job name described as {code!r}: {message!r}"
    assert message.startswith(f"Inference recommendations job {job_name} for ") and message.endswith(
        " not found."
    ), f"the refused job name described with message {message!r}"

    code, message = _refusal(lambda: sm.list_inference_recommendations_job_steps(JobName=job_name))
    assert code == "ResourceNotFound", f"the refused job name listed its steps as {code!r}: {message!r}"
    assert message.startswith(f"Inference recommendations job {job_name} for ") and message.endswith(
        " not found."
    ), f"the refused job name listed its steps with message {message!r}"

    listed = sm.list_inference_recommendations_jobs(NameContains=job_name)[
        "InferenceRecommendationsJobs"
    ]
    assert listed == [], f"a listing filtered to the refused job name returned {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
