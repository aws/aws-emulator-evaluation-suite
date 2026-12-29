"""converse-under-a-response-stream-only-role-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-under-a-response-stream-only-role-denied"
GROUP = "iam-action-mapping"
SERVICES = ["bedrock-runtime", "iam", "sts"]

_MODEL = "amazon.nova-lite-v1:0"
_STATEMENTS = "stream-only"
_PROMPT = [{"role": "user", "content": [{"text": "Name one primary colour."}]}]
_CONFIG = {"maxTokens": 16, "temperature": 0.0}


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


def _once_propagated(fn, label, ctx):
    """Run ``fn``, retrying an AccessDenied a fresh grant can answer for a while; 10 tries."""
    wait = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if (not exc.response["Error"]["Code"].startswith("AccessDenied")
                    or attempt == 9 or left < wait + 60):
                raise AssertionError(f"{label} kept being refused: {exc.response['Error']!r}")
        time.sleep(wait)
        wait = min(wait * 2, 20.0)
    raise AssertionError(f"{label} kept being refused")


def _streamed(rt):
    """Open a ConverseStream and return (text, stopReason, usage) once the stream ends."""
    pieces, stop, usage = [], None, None
    for event in rt.converse_stream(modelId=_MODEL, messages=_PROMPT,
                                    inferenceConfig=_CONFIG)["stream"]:
        pieces.append(event.get("contentBlockDelta", {}).get("delta", {}).get("text", ""))
        stop = event.get("messageStop", {}).get("stopReason", stop)
        usage = event.get("metadata", {}).get("usage", usage)
    return "".join(pieces), stop, usage


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Converse is authorised as bedrock:InvokeModel, not as the streaming action: a role allowed
    only InvokeModelWithResponseStream streams but is refused Converse until InvokeModel is added.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    target = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL}"

    role = ctx.unique_name("sim2real-xsvc-brt-sonly-")
    assume_doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume_doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"unexpected role ARN form {arn!r}"

    def _allow(*actions):
        doc = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": list(actions), "Resource": target}]}
        iam.put_role_policy(RoleName=role, PolicyName=_STATEMENTS, PolicyDocument=json.dumps(doc))

    _allow("bedrock:InvokeModelWithResponseStream")
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_STATEMENTS), "NoSuchEntity"))

    session = ctx.unique_name("brt-sonly-")
    keys = _once_propagated(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"],
        "AssumeRole on the new role", ctx)
    rt = ctx.client("bedrock-runtime", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"]})

    # Positive control: the streaming grant really serves ConverseStream for this session.
    text, stop, usage = _once_propagated(lambda: _streamed(rt), "ConverseStream", ctx)
    assert stop in ("end_turn", "max_tokens") and text.strip(), (
        f"the stream under its own grant did not deliver a finished answer: stop={stop!r} "
        f"text={text!r}")
    assert usage is not None and usage["outputTokens"] > 0, (
        f"the stream's metadata reported no output tokens: {usage!r}")

    got = _refusal(lambda: rt.converse(modelId=_MODEL, messages=_PROMPT, inferenceConfig=_CONFIG))
    who = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"
    want = ("AccessDeniedException",
            f"User: {who} is not authorized to perform: bedrock:InvokeModel on resource: "
            f"{target} because no identity-based policy allows the bedrock:InvokeModel action")
    assert got == want, (
        f"Converse under a stream-only role should be refused for bedrock:InvokeModel; "
        f"expected {want!r}, got {got!r}")

    # Restore: add bedrock:InvokeModel and the identical Converse request is answered.
    _allow("bedrock:InvokeModelWithResponseStream", "bedrock:InvokeModel")
    answered = _once_propagated(
        lambda: rt.converse(modelId=_MODEL, messages=_PROMPT, inferenceConfig=_CONFIG),
        "Converse after granting bedrock:InvokeModel", ctx)
    assert answered["usage"]["outputTokens"] > 0, (
        f"Converse after the grant generated nothing: usage={answered['usage']!r}")
    reply = "".join(b.get("text", "") for b in answered["output"]["message"]["content"])
    assert reply.strip(), f"Converse after the grant returned no text: {answered['output']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
