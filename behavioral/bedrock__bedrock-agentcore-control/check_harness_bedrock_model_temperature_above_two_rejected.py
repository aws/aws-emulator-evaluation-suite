"""harness-bedrock-model-temperature-above-two-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-bedrock-model-temperature-above-two-rejected"
GROUP = "model-config"
SERVICES = ["bedrock", "bedrock-agentcore-control"]

_MODEL = "amazon.nova-micro-v1:0"
_READY_WAIT_S = 600
_DELETE_WAIT_S = 600
_POLICY = "one-profile"
_EXPECTED_MESSAGE = (
    "1 validation error detected: Value '2.5' at 'model.bedrockModelConfig.temperature' "
    "failed to satisfy constraint: Member must have value less than or equal to 2.0"
)



def _regional_profile(bedrock) -> dict:
    """The system-defined profile that routes the model within this Region's own geography."""
    pages = bedrock.get_paginator("list_inference_profiles").paginate(typeEquals="SYSTEM_DEFINED")
    found = [p for page in pages for p in page["inferenceProfileSummaries"]
             if p["inferenceProfileId"].endswith("." + _MODEL)
             and not p["inferenceProfileId"].startswith("global.")]
    assert len(found) == 1, f"expected one geographic profile for the model, found {len(found)}"
    return found[0]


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


def _names(control) -> set[str]:
    pages = control.get_paginator("list_harnesses").paginate()
    return {h["harnessName"] for page in pages for h in page.get("harnesses", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHarness refuses a Bedrock model config whose temperature is above 2.0 with
    ValidationException and creates nothing, while the same Bedrock-resolved model at the
    legal maximum 2.0 creates a READY harness that reads back that temperature.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    bedrock = ctx.client("bedrock")

    profile = _regional_profile(bedrock)
    assert profile["status"] == "ACTIVE", f"the inference profile is {profile['status']!r}"
    model_id = profile["inferenceProfileId"]

    role_name = ctx.unique_name("sim2real-xsvc-htmp-")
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
                           "Resource": [profile["inferenceProfileArn"],
                                        *[m["modelArn"] for m in profile["models"]]]}],
        }),
    )

    def attempt(name: str, temperature: float):
        return control.create_harness(
            harnessName=name, executionRoleArn=role_arn, tags={"sim2real": CHECK},
            model={"bedrockModelConfig": {"modelId": model_id, "temperature": temperature}},
        )

    # The legal neighbour first; its retry also waits out IAM propagation of the new role.
    legal_name = "".join(ch for ch in ctx.unique_name("tmpok") if ch.isalnum())[:40]
    created = None
    for n in range(10):
        try:
            created = attempt(legal_name, 2.0)["harness"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "Role validation failed" not in err["Message"]:
                raise
            time.sleep(min(3 * (n + 1), 15))
    assert created, "the execution role never became assumable by the harness service"
    legal_id = created["harnessId"]
    harness_ids.append(legal_id)
    ctx.on_cleanup(lambda: _remove_harness(control, legal_id))

    refused_name = "".join(ch for ch in ctx.unique_name("tmpno") if ch.isalnum())[:40]
    try:
        accepted = attempt(refused_name, 2.5)["harness"]
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        harness_ids.append(accepted["harnessId"])
        ctx.on_cleanup(lambda: _remove_harness(control, accepted["harnessId"]))
        raise AssertionError(f"temperature 2.5 was accepted: {accepted.get('status')!r}")
    assert code == "ValidationException", f"temperature 2.5 was refused with {code!r}"
    assert message == _EXPECTED_MESSAGE, (
        f"expected message {_EXPECTED_MESSAGE!r}, got {message!r}"
    )

    deadline = time.monotonic() + min(_READY_WAIT_S, max((ctx.time_left() or 900) - 120, 60))
    harness, reads = created, 0
    while harness["status"] == "CREATING" and time.monotonic() < deadline:
        reads += 1
        time.sleep(_backoff(reads))
        harness = control.get_harness(harnessId=legal_id)["harness"]
    assert harness["status"] == "READY", f"the temperature 2.0 harness ended {harness['status']!r}"
    config = harness["model"]["bedrockModelConfig"]
    assert config["modelId"] == model_id and config.get("temperature") == 2.0, (
        f"the legal harness reads back model config {config!r}"
    )

    names = _names(control)
    assert legal_name in names, "the temperature 2.0 harness is missing from ListHarnesses"
    assert refused_name not in names, "the refused temperature 2.5 harness appears in ListHarnesses"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
