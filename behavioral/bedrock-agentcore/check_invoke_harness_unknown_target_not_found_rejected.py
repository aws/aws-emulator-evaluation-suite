"""invoke-harness-unknown-target-not-found-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-harness-unknown-target-not-found-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control"]

# Nova Micro through the geographic inference profile that serves the endpoint's Region: the bare
# model id has no on-demand throughput in some Regions.
_PROFILE_GEO = {"us": "us", "eu": "eu", "ap": "apac"}
_HARNESS_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,39}-[a-zA-Z0-9]{10}")


def _model_for(region):
    geo = _PROFILE_GEO.get(region.split("-")[0])
    assert geo, f"no Nova Micro inference profile serves Region {region!r}"
    return f"{geo}.amazon.nova-micro-v1:0"


def _assert_harness_missing(got, what):
    """InvokeHarness's refusal: ResourceNotFoundException saying the harness is missing."""
    code, message = got
    assert code == "ResourceNotFoundException", f"{what} gave code {code!r}: {message!r}"
    assert message.startswith("Harness") and message.endswith(" not found."), (
        f"{what} gave message {message!r}, not one saying the harness is not found"
    )


def _assert_agent_missing(got, what):
    """GetHarness's not-found refusal: the message names the id between a fixed lead and tail."""
    code, message = got
    assert code == "ResourceNotFoundException", f"{what} gave code {code!r}: {message!r}"
    assert message.startswith("Agent with name ") and message.endswith(" not found."), (
        f"{what} gave message {message!r}, not one saying the agent is not found"
    )


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises naming its result."""
    try:
        outcome = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the invocation was expected to be refused but returned {outcome!r}")


def _swallow_missing(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _wait_status(read, done, *, what, budget_s=300.0):
    """Poll ``read`` until ``done(status)``; raise on a *_FAILED status or when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        status, reason = read()
        if done(status):
            return status
        if status.endswith("_FAILED"):
            raise AssertionError(f"{what} reached {status!r}: {reason!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _harness_status(control, harness_id):
    """(status, failureReason) of the harness; ("GONE", None) once GetHarness no longer finds it."""
    try:
        harness = control.get_harness(harnessId=harness_id)["harness"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE", None
        raise
    return harness["status"], harness.get("failureReason")


def _remove_harness(control, harness_id):
    status, _ = _harness_status(control, harness_id)
    if status == "GONE":
        return
    if status not in ("DELETING",):
        _wait_status(lambda: _harness_status(control, harness_id),
                     lambda s: s not in ("CREATING", "UPDATING"), what="harness before delete")
        _swallow_missing(lambda: control.delete_harness(harnessId=harness_id),
                         "ResourceNotFoundException")()
    _wait_status(lambda: _harness_status(control, harness_id), lambda s: s == "GONE",
                 what="harness delete", budget_s=420.0)


def _role(ctx, iam):
    name = ctx.unique_name("sim2real-harness-exec-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream",
                   "bedrock:Converse", "bedrock:ConverseStream"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="model-invoke", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="model-invoke"), "NoSuchEntity"))
    return arn


def _create_harness(ctx, control, role_arn, model):
    name = ctx.unique_name("sim2realnf").replace("-", "_")[:40]
    last = None
    for attempt in range(8):
        try:
            harness = control.create_harness(
                harnessName=name, executionRoleArn=role_arn,
                model={"bedrockModelConfig": {"modelId": model}},
                memory={"disabled": {}}, tags={"sim2real": CHECK},
            )["harness"]
            ctx.on_cleanup(lambda hid=harness["harnessId"]: _remove_harness(control, hid))
            return harness
        except ClientError as err:
            # A freshly created role is not yet assumable: bounded retry with backoff.
            if err.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            last = err
            time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError(f"CreateHarness kept refusing the new role: {last}")


def _drain(stream):
    kinds, errors = [], []
    for event in stream:
        for key in event:
            kinds.append(key)
            if key in ("internalServerException", "validationException", "runtimeClientError"):
                errors.append({key: event[key]})
    return kinds, errors


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InvokeHarness answers ResourceNotFoundException for an endpoint qualifier the harness lacks,
    for a harness id never created and for a harness once deleted, while the live DEFAULT answers.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    role_arn = _role(ctx, iam)
    harness = _create_harness(ctx, control, role_arn, _model_for(ctx.region))
    harness_id, harness_arn = harness["harnessId"], harness["arn"]
    assert _HARNESS_ID.fullmatch(harness_id), f"CreateHarness returned a {len(harness_id)}-char id"
    parts = harness_arn.split(":")
    assert len(parts) == 6 and parts[0] == "arn" and parts[1], (
        f"CreateHarness returned an ARN of {len(parts)} colon-separated fields"
    )
    assert parts[2:5] == ["bedrock-agentcore", ctx.region, ctx.account], (
        f"CreateHarness returned an ARN for service {parts[2]!r} in Region {parts[3]!r}"
    )
    assert parts[5] == f"harness/{harness_id}", "the harness ARN does not end in harness/<its id>"
    _wait_status(lambda: _harness_status(control, harness_id), lambda s: s == "READY",
                 what="harness create")

    def invoke(arn, **extra):
        return data.invoke_harness(
            harnessArn=arn, runtimeSessionId=f"sim2real-{uuid.uuid4().hex}",
            messages=[{"role": "user", "content": [{"text": "Say hello in one word."}]}], **extra)

    kinds, errors = _drain(invoke(harness_arn)["stream"])
    assert errors == [], (
        f"the live harness streamed error events (is the model served?): {errors!r}"
    )
    assert "messageStart" in kinds and kinds[-1] in ("messageStop", "metadata"), (
        f"the live harness stream did not run a whole message: {kinds!r}"
    )
    assert "contentBlockDelta" in kinds, f"the live harness streamed no content: {kinds!r}"

    got = _refusal(lambda: invoke(harness_arn, qualifier="nosuchendpoint"))
    _assert_harness_missing(got, "an endpoint qualifier the harness lacks")

    # The same ARN with the id's 10-character suffix replaced: a harness id never created.
    never_created = harness_arn[:-10] + "Zz9Zz9Zz9Z"
    got = _refusal(lambda: invoke(never_created))
    _assert_harness_missing(got, "a harness id never created")

    # The same harness still answers after both refusals: they changed nothing.
    kinds, errors = _drain(invoke(harness_arn)["stream"])
    assert errors == [] and "contentBlockDelta" in kinds, (
        f"the live harness stopped answering after the refusals: {kinds!r} {errors!r}"
    )

    _remove_harness(control, harness_id)
    got = _refusal(lambda: control.get_harness(harnessId=harness_id))
    _assert_agent_missing(got, "GetHarness on the deleted harness")
    got = _refusal(lambda: invoke(harness_arn))
    _assert_harness_missing(got, "invoking the deleted harness")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
