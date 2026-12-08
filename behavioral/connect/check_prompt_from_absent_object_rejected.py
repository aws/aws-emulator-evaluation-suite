"""prompt-from-absent-object-rejected."""
from __future__ import annotations

import re
import struct
import time
import uuid

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-from-absent-object-rejected"
GROUP = "prompts"
SERVICES = ["connect"]

_SAMPLES = 4096
# 8-bit unsigned PCM one step below its midpoint: linear -256 once widened to 16 bits.
_SAMPLE = 0x7F
_PROMPT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _mulaw(pcm8: int) -> int:
    """G.711 mu-law code of an 8-bit unsigned PCM sample widened to 16-bit linear."""
    linear = (pcm8 - 128) << 8
    sign = 0x80 if linear < 0 else 0
    magnitude = min(abs(linear), 32635) + 0x84
    exponent = magnitude.bit_length() - 8
    mantissa = (magnitude >> (exponent + 3)) & 0x0F
    return ~(sign | (exponent << 4) | mantissa) & 0xFF


def _pcm_wav() -> bytes:
    """A half-second 8 kHz mono 8-bit PCM WAV holding one constant sample value."""
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)
    return (
        b"RIFF" + struct.pack("<I", 4 + 8 + len(fmt) + 8 + _SAMPLES) + b"WAVE"
        + b"fmt " + struct.pack("<I", len(fmt)) + fmt
        + b"data" + struct.pack("<I", _SAMPLES) + bytes([_SAMPLE]) * _SAMPLES
    )


def _chunks(wav: bytes) -> dict:
    """The RIFF/WAVE sub-chunks of ``wav`` by id."""
    assert wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", f"not a RIFF/WAVE file: {wav[:12]!r}"
    found, pos = {}, 12
    while pos + 8 <= len(wav):
        cid, size = wav[pos:pos + 4], struct.unpack("<I", wav[pos + 4:pos + 8])[0]
        found[cid] = wav[pos + 8:pos + 8 + size]
        pos += 8 + size + (size & 1)
    return found


def _error(fn) -> tuple:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_active(connect, instance_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_instance(connect, instance_id: str, budget_s: float) -> None:
    """DeleteInstance, then poll DescribeInstance until the id is not found."""
    try:
        connect.delete_instance(InstanceId=instance_id, ClientToken=str(uuid.uuid4()))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still readable {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _masked(got: tuple, prompt_id: str) -> tuple:
    """``got`` with the prompt id masked in its message, so the message is graded by template."""
    code, msg = got
    return code, (msg or "").replace(prompt_id, "<prompt-id>")


def _prompt_names(connect, instance_id: str) -> dict:
    pages = connect.get_paginator("list_prompts").paginate(InstanceId=instance_id)
    return {p["Name"]: p["Id"] for page in pages for p in page["PromptSummaryList"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """CreatePrompt naming an S3 key that does not exist is refused and leaves no prompt behind;
    the same name from the stored key succeeds and its file is served back as 8 kHz mu-law audio.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_CreatePrompt.html
    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/prompts.html
    """
    connect = ctx.client("connect")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-prompt-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="hold.wav", Body=_pcm_wav(), ContentType="audio/wav")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="hold.wav"), "NoSuchKey"))

    alias = ctx.unique_name("sim2real-behav-prompt-")
    instance = connect.create_instance(
        ClientToken=str(uuid.uuid4()), IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias, InboundCallsEnabled=False, OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id = instance["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _delete_instance(
        connect, iid, max(60.0, min(300.0, ctx.time_left() - 30))))
    status = _wait_active(connect, instance_id, max(120.0, ctx.time_left() - 240))
    assert status == "ACTIVE", f"instance ended {status!r}, expected ACTIVE"

    name = ctx.unique_name("sim2real-behav-prompt-")
    got = _error(lambda: connect.create_prompt(
        InstanceId=instance_id, Name=name, S3Uri=f"s3://{bucket}/absent.wav"))
    assert got == ("InvalidRequestException", "The specified key does not exist."), (
        f"CreatePrompt from a key that does not exist gave {got!r}"
    )
    listed = _prompt_names(connect, instance_id)
    assert name not in listed, "the refused CreatePrompt left a prompt of that name in ListPrompts"

    created = connect.create_prompt(
        InstanceId=instance_id, Name=name, Description="hold tone",
        S3Uri=f"s3://{bucket}/hold.wav", Tags={"sim2real": CHECK},
    )
    prompt_id = created["PromptId"]
    assert _PROMPT_ID.fullmatch(prompt_id), f"PromptId is not a UUID: length {len(prompt_id)}"
    ctx.on_cleanup(_teardown(
        lambda pid=prompt_id: connect.delete_prompt(InstanceId=instance_id, PromptId=pid),
        "ResourceNotFoundException"))
    assert created["PromptARN"] == f"{instance['Arn']}/prompt/{prompt_id}", (
        f"PromptARN is not the instance ARN plus /prompt/<PromptId>: shape {len(created['PromptARN'])}"
    )

    described = connect.describe_prompt(InstanceId=instance_id, PromptId=prompt_id)["Prompt"]
    assert (described["Name"], described.get("Description")) == (name, "hold tone"), (
        f"DescribePrompt returned name/description {described.get('Description')!r}"
    )
    assert _prompt_names(connect, instance_id).get(name) == prompt_id, (
        "ListPrompts does not list the created prompt under its name and id"
    )

    url = connect.get_prompt_file(InstanceId=instance_id, PromptId=prompt_id)["PromptPresignedUrl"]
    resp = requests.get(ctx.endpoint_url(url), verify=ctx.http_verify, timeout=60)
    assert resp.status_code == 200, f"GET of the prompt file URL answered {resp.status_code}"
    chunks = _chunks(resp.content)
    fmt = struct.unpack("<HHIIHH", chunks[b"fmt "][:16])
    assert fmt == (7, 1, 8000, 8000, 1, 8), (
        f"(format, channels, rate, byte rate, block align, bits) of the served file were {fmt!r},"
        f" expected 8 kHz mono 8-bit mu-law (7, 1, 8000, 8000, 1, 8)"
    )
    data = chunks[b"data"]
    assert len(data) == _SAMPLES, f"served file holds {len(data)} samples, uploaded {_SAMPLES}"
    expected = _mulaw(_SAMPLE)
    assert set(data) == {expected}, (
        f"served samples were {sorted(set(data))!r}, expected only mu-law {expected:#x}"
    )

    connect.delete_prompt(InstanceId=instance_id, PromptId=prompt_id)
    gone = ("ResourceNotFoundException", "Prompt not found: <prompt-id>")
    got = _masked(_error(
        lambda: connect.describe_prompt(InstanceId=instance_id, PromptId=prompt_id)), prompt_id)
    assert got == gone, f"DescribePrompt after DeletePrompt gave {got!r}"
    got = _masked(_error(
        lambda: connect.get_prompt_file(InstanceId=instance_id, PromptId=prompt_id)), prompt_id)
    assert got == gone, f"GetPromptFile after DeletePrompt gave {got!r}"
    got = _masked(_error(
        lambda: connect.delete_prompt(InstanceId=instance_id, PromptId=prompt_id)), prompt_id)
    assert got == gone, f"a second DeletePrompt gave {got!r}"
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 400))
    while prompt_id in _prompt_names(connect, instance_id).values():
        assert time.monotonic() < deadline, "ListPrompts still lists the deleted prompt id"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
