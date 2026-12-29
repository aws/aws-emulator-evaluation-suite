"""converse-stream-under-an-invoke-model-only-role-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-stream-under-an-invoke-model-only-role-denied"
GROUP = "iam-action-mapping"
SERVICES = ["bedrock-runtime", "iam", "sts"]

_MODEL = "amazon.nova-lite-v1:0"
_POLICY_NAME = "bedrock-inference"
_ASK = [{"role": "user", "content": [{"text": "Answer with the one word: yes"}]}]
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


def _until_allowed(fn, what, ctx):
    """Call ``fn`` until a new role's grant reaches Bedrock: retries only AccessDenied, 10 tries."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if (not exc.response["Error"]["Code"].startswith("AccessDenied")
                    or attempt == 9 or left < delay + 60):
                raise AssertionError(f"{what} never became allowed: {exc.response['Error']!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError(f"{what} never became allowed")


def _drain(stream_response):
    """The text, stop reason and usage a ConverseStream event stream carries."""
    text, stop, usage = [], None, None
    for event in stream_response["stream"]:
        if "contentBlockDelta" in event:
            text.append(event["contentBlockDelta"]["delta"].get("text", ""))
        elif "messageStop" in event:
            stop = event["messageStop"]["stopReason"]
        elif "metadata" in event:
            usage = event["metadata"]["usage"]
    return "".join(text), stop, usage


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ConverseStream is authorised as bedrock:InvokeModelWithResponseStream: a role allowed only
    bedrock:InvokeModel converses but is refused the stream, and adding the action lets it stream.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL}"

    role_name = ctx.unique_name("sim2real-xsvc-brt-stream-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"CreateRole returned an ARN of the wrong form: {role_arn!r}")

    def _grant(actions):
        iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": model_arn}]}))

    _grant(["bedrock:InvokeModel"])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME),
        "NoSuchEntity"))

    session = ctx.unique_name("brt-stream-")
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"],
        "assuming the new role", ctx)
    rt = ctx.client("bedrock-runtime", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})

    # Positive control: the granted action serves Converse for this very session and model.
    answer = _until_allowed(
        lambda: rt.converse(modelId=_MODEL, messages=_ASK, inferenceConfig=_LIMITS),
        "Converse under bedrock:InvokeModel", ctx)
    assert answer["stopReason"] in ("end_turn", "max_tokens"), (
        f"Converse under the granted action did not finish a generation: {answer['stopReason']!r}")
    assert answer["usage"]["outputTokens"] > 0, (
        f"Converse under the granted action generated nothing: usage={answer['usage']!r}")

    code, message = _refusal(lambda: rt.converse_stream(
        modelId=_MODEL, messages=_ASK, inferenceConfig=_LIMITS))
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    expected = (
        f"User: {caller} is not authorized to perform: bedrock:InvokeModelWithResponseStream on "
        f"resource: {model_arn} because no identity-based policy allows the "
        f"bedrock:InvokeModelWithResponseStream action")
    assert (code, message) == ("AccessDeniedException", expected), (
        f"ConverseStream under an InvokeModel-only role should be refused for the streaming "
        f"action; expected {('AccessDeniedException', expected)!r}, got {(code, message)!r}")

    # The same session keeps conversing, so the refusal is the action and not a dead session.
    again = rt.converse(modelId=_MODEL, messages=_ASK, inferenceConfig=_LIMITS)
    assert again["usage"]["outputTokens"] > 0, (
        f"Converse stopped working after the refused stream: usage={again['usage']!r}")

    # Restore: grant the streaming action and the identical ConverseStream request now streams.
    _grant(["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"])
    text, stop, usage = _drain(_until_allowed(
        lambda: rt.converse_stream(modelId=_MODEL, messages=_ASK, inferenceConfig=_LIMITS),
        "ConverseStream after granting bedrock:InvokeModelWithResponseStream", ctx))
    assert stop in ("end_turn", "max_tokens"), (
        f"the granted stream ended without a messageStop of a finished turn: {stop!r}")
    assert text.strip(), f"the granted stream carried no text deltas; got {text!r}"
    assert usage is not None and usage["outputTokens"] > 0, (
        f"the granted stream's metadata reported no generated tokens: {usage!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
