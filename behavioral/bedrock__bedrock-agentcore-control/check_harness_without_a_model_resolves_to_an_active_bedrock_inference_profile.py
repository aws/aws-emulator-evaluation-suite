"""harness-without-a-model-resolves-to-an-active-bedrock-inference-profile."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-without-a-model-resolves-to-an-active-bedrock-inference-profile"
GROUP = "defaults"
SERVICES = ["bedrock", "bedrock-agentcore-control"]

_READY_WAIT_S = 600
_DELETE_WAIT_S = 600
_POLICY = "model-invocation"



def _harness_name(ctx) -> str:
    return "".join(ch for ch in ctx.unique_name("dflt") if ch.isalnum())[:40]


def _backoff(reads: int) -> float:
    """Seconds before the next read: from 2 s, growing to 15 s, so a long wait stays a few dozen calls."""
    return min(2.0 * 1.4 ** (reads - 1), 15.0)


def _gone(control, harness_id: str, deadline: float) -> bool:
    """Poll until the harness no longer reads; False when the deadline passes first."""
    reads = 0
    while time.monotonic() < deadline:
        try:
            control.get_harness(harnessId=harness_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        reads += 1
        time.sleep(_backoff(reads))
    return False


def _remove_harness(control, harness_id: str, budget_s: float = _DELETE_WAIT_S) -> None:
    """Wait out CREATING or UPDATING, delete the harness, then poll until it no longer reads."""
    deadline = time.monotonic() + budget_s
    reads = 0
    while time.monotonic() < deadline:
        try:
            status = control.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING"):
            break
        reads += 1
        time.sleep(_backoff(reads))
    try:
        control.delete_harness(harnessId=harness_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    if not _gone(control, harness_id, deadline):
        raise AssertionError(f"harness still present {budget_s}s after DeleteHarness")


def _drop_role(iam, control, role_name: str, harness_ids: list, budget_s: float = _DELETE_WAIT_S):
    """Delete the execution role only once every harness that uses it is gone."""
    deadline = time.monotonic() + budget_s
    for harness_id in harness_ids:
        if not _gone(control, harness_id, deadline):
            raise AssertionError("a harness still exists; its execution role is kept")
    for undo in (lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY),
                 lambda: iam.delete_role(RoleName=role_name)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _create(ctx, control, role_arn: str) -> dict:
    """CreateHarness with no model, retried while IAM has not yet propagated the new role."""
    name = _harness_name(ctx)
    for attempt in range(10):
        try:
            return control.create_harness(
                harnessName=name, executionRoleArn=role_arn, tags={"sim2real": CHECK}
            )["harness"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "Role validation failed" not in err["Message"]:
                raise
            time.sleep(min(3 * (attempt + 1), 15))
    raise AssertionError("the execution role never became assumable by the harness service")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A harness created without a model is assigned a Bedrock model, and that model id resolves
    in Bedrock to an ACTIVE system-defined inference profile in the caller's own partition.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-models.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    bedrock = ctx.client("bedrock")

    role_name = ctx.unique_name("sim2real-xsvc-hdm-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    harness_ids: list[str] = []
    ctx.on_cleanup(lambda: _drop_role(iam, control, role_name, harness_ids))
    iam.put_role_policy(
        RoleName=role_name, PolicyName=_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                           "Resource": ["arn:aws:bedrock:*::foundation-model/*",
                                        f"arn:aws:bedrock:*:{ctx.account}:inference-profile/*"]}],
        }),
    )
    partition = role_arn.split(":")[1]

    created = _create(ctx, control, role_arn)
    harness_id = created["harnessId"]
    harness_ids.append(harness_id)
    ctx.on_cleanup(lambda: _remove_harness(control, harness_id))

    deadline = time.monotonic() + min(_READY_WAIT_S, max((ctx.time_left() or 900) - 120, 60))
    harness, reads = created, 0
    while harness["status"] == "CREATING" and time.monotonic() < deadline:
        reads += 1
        time.sleep(_backoff(reads))
        harness = control.get_harness(harnessId=harness_id)["harness"]
    assert harness["status"] == "READY", f"the harness ended {harness['status']!r}"

    model = harness.get("model") or {}
    assert list(model) == ["bedrockModelConfig"], (
        f"the assigned model config has members {sorted(model)!r}, expected only bedrockModelConfig"
    )
    model_id = model["bedrockModelConfig"].get("modelId")
    assert model_id, f"the assigned Bedrock model config has no modelId: {model!r}"
    assert created.get("model") == harness["model"], (
        f"the model reported at create {created.get('model')!r} differs from the READY harness's "
        f"{harness['model']!r}"
    )

    profile = bedrock.get_inference_profile(inferenceProfileIdentifier=model_id)
    assert profile["inferenceProfileId"] == model_id, (
        f"Bedrock resolved {model_id!r} to profile {profile['inferenceProfileId']!r}"
    )
    assert profile["status"] == "ACTIVE", f"the assigned profile is {profile['status']!r}"
    assert profile["type"] == "SYSTEM_DEFINED", f"the assigned profile type is {profile['type']!r}"
    profile_arn = profile["inferenceProfileArn"].split(":")
    assert profile_arn[1] == partition, (
        f"the profile is in partition {profile_arn[1]!r}, the caller in {partition!r}"
    )
    routed = [m["modelArn"].split(":")[1] for m in profile["models"]]
    assert routed and set(routed) == {partition}, (
        f"the profile routes to models in partitions {routed!r}, expected only {partition!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
