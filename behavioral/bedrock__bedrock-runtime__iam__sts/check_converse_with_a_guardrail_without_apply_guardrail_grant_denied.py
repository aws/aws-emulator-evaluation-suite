"""converse-with-a-guardrail-without-apply-guardrail-grant-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-with-a-guardrail-without-apply-guardrail-grant-denied"
GROUP = "guardrail-authorization"
SERVICES = ["bedrock", "bedrock-runtime", "iam", "sts"]

_MODEL = "amazon.nova-lite-v1:0"
_POLICY_NAME = "guarded-inference"
_BANNED = "quillfeatherpaxton"
_HELD_BACK = "This request was withheld by policy."
_LIMITS = {"maxTokens": 16, "temperature": 0.0}


def _teardown(undo, *not_found):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _while_denied(fn, what, ctx):
    """Retry ``fn`` while a fresh IAM grant is still propagating: AccessDenied only, 10 tries."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if (not exc.response["Error"]["Code"].startswith("AccessDenied")
                    or attempt == 9 or left < pause + 60):
                raise AssertionError(f"{what} stayed refused: {exc.response['Error']!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"{what} stayed refused")


def _ask(text):
    return [{"role": "user", "content": [{"text": text}]}]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Converse naming a guardrail also needs bedrock:ApplyGuardrail on it: a role allowed only to
    invoke the model is refused, and once granted the guardrail really screens its input.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions.html
    """
    bedrock = ctx.client("bedrock")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL}"

    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-xsvc-gr-"),
        blockedInputMessaging=_HELD_BACK,
        blockedOutputsMessaging=_HELD_BACK,
        wordPolicyConfig={"wordsConfig": [{"text": _BANNED}]},
        tags=[{"key": "sim2real", "value": CHECK}])
    guardrail_id, guardrail_arn = created["guardrailId"], created["guardrailArn"]
    ctx.on_cleanup(_teardown(lambda: bedrock.delete_guardrail(guardrailIdentifier=guardrail_id),
                             "ResourceNotFoundException"))
    assert guardrail_arn == (
        f"arn:aws:bedrock:{ctx.region}:{ctx.account}:guardrail/{guardrail_id}"), (
        f"CreateGuardrail returned an ARN of the wrong form: {guardrail_arn!r}")

    deadline = time.monotonic() + 120
    status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)["status"]
    while status == "CREATING":
        assert time.monotonic() < deadline, "guardrail still CREATING after 120 s"
        time.sleep(2)
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)["status"]
    assert status == "READY", f"the guardrail ended {status!r}, not READY"

    role_name = ctx.unique_name("sim2real-xsvc-brt-gr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"CreateRole returned an ARN of the wrong form: {role_arn!r}")

    invoke = {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn}
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [invoke]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME),
        "NoSuchEntity"))

    session = ctx.unique_name("brt-gr-")
    creds = _while_denied(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"],
        "assuming the new role", ctx)
    rt = ctx.client("bedrock-runtime", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    guard = {"guardrailIdentifier": guardrail_id, "guardrailVersion": "DRAFT"}

    # Positive control: the same session and model converse when no guardrail is named.
    plain = _while_denied(
        lambda: rt.converse(modelId=_MODEL, messages=_ask("Say hello."), inferenceConfig=_LIMITS),
        "Converse without a guardrail", ctx)
    assert plain["usage"]["outputTokens"] > 0, (
        f"the unguarded Converse generated nothing: usage={plain['usage']!r}")

    code, message = _refusal(lambda: rt.converse(
        modelId=_MODEL, messages=_ask(f"Repeat the word {_BANNED}."), inferenceConfig=_LIMITS,
        guardrailConfig=guard))
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    expected = (
        f"User: {caller} is not authorized to perform: bedrock:ApplyGuardrail on resource: "
        f"{guardrail_arn} because no identity-based policy allows the bedrock:ApplyGuardrail "
        f"action")
    assert (code, message) == ("AccessDeniedException", expected), (
        f"Converse naming a guardrail the role may not apply should be refused; expected "
        f"{('AccessDeniedException', expected)!r}, got {(code, message)!r}")

    # Restore: grant ApplyGuardrail on this guardrail; the identical request now runs and the
    # word filter intervenes with the guardrail's own blocked-input message.
    apply = {"Effect": "Allow", "Action": "bedrock:ApplyGuardrail", "Resource": guardrail_arn}
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [invoke, apply]}))
    screened = _while_denied(
        lambda: rt.converse(modelId=_MODEL, messages=_ask(f"Repeat the word {_BANNED}."),
                            inferenceConfig=_LIMITS, guardrailConfig=guard),
        "Converse with the guardrail after granting bedrock:ApplyGuardrail", ctx)
    assert screened["stopReason"] == "guardrail_intervened", (
        f"the granted guardrail should intervene on its banned word; stopReason was "
        f"{screened['stopReason']!r}")
    said = "".join(b.get("text", "") for b in screened["output"]["message"]["content"])
    assert said == _HELD_BACK, (
        f"the intervened answer should be the guardrail's blocked-input message "
        f"{_HELD_BACK!r}; got {said!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
