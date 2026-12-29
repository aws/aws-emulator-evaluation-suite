"""list-imported-models-names-model-imported-through-service-role."""
from __future__ import annotations

import array
import json
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-imported-models-names-model-imported-through-service-role"
GROUP = "model-import"
SERVICES = ["bedrock", "iam"]

_PREFIX = "checkpoint/"
_LIST_POLICY = "imported-list"
_SESSION = "imported-lister"
# A one-layer Llama layout whose head size (hidden / heads = 32) is one Custom Model Import accepts.
_HIDDEN, _HEADS, _FFN, _VOCAB = 64, 2, 64, 32000
_SPECIAL = ["<unk>", "<s>", "</s>"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's length: ``cap_s``, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _weights() -> bytes:
    """A safetensors file with every tensor of the one-layer layout, filled with a fixed pattern."""
    row = array.array("f", [((j * 37) % 17 - 8) * 0.002 for j in range(max(_HIDDEN, _FFN))])
    shapes = {"model.embed_tokens.weight": (_VOCAB, _HIDDEN), "lm_head.weight": (_VOCAB, _HIDDEN),
              "model.norm.weight": (_HIDDEN,)}
    layer = "model.layers.0."
    for proj in ("q_proj", "k_proj", "v_proj", "o_proj"):
        shapes[f"{layer}self_attn.{proj}.weight"] = (_HIDDEN, _HIDDEN)
    shapes[f"{layer}mlp.gate_proj.weight"] = (_FFN, _HIDDEN)
    shapes[f"{layer}mlp.up_proj.weight"] = (_FFN, _HIDDEN)
    shapes[f"{layer}mlp.down_proj.weight"] = (_HIDDEN, _FFN)
    shapes[f"{layer}input_layernorm.weight"] = (_HIDDEN,)
    shapes[f"{layer}post_attention_layernorm.weight"] = (_HIDDEN,)
    header, blobs, at = {}, [], 0
    for name, shape in shapes.items():
        width = shape[-1]
        blob = (row[:width] * (shape[0] if len(shape) == 2 else 1)).tobytes()
        header[name] = {"dtype": "F32", "shape": list(shape), "data_offsets": [at, at + len(blob)]}
        blobs.append(blob)
        at += len(blob)
    head = json.dumps(header).encode()
    head += b" " * (-len(head) % 8)
    return struct.pack("<Q", len(head)) + head + b"".join(blobs)


def _checkpoint_files() -> dict:
    """config.json, the weights and a byte-fallback BPE tokenizer whose vocabulary is _VOCAB long."""
    unk, bos, eos = _SPECIAL
    vocab = _SPECIAL + [f"<0x{b:02X}>" for b in range(256)] + ["▁"]
    vocab += [f"▁w{n}" for n in range(_VOCAB - len(vocab))]
    config = {
        "architectures": ["LlamaForCausalLM"], "model_type": "llama", "torch_dtype": "float32",
        "hidden_size": _HIDDEN, "intermediate_size": _FFN, "num_hidden_layers": 1,
        "num_attention_heads": _HEADS, "num_key_value_heads": _HEADS, "vocab_size": _VOCAB,
        "max_position_embeddings": 2048, "rms_norm_eps": 1e-6, "hidden_act": "silu",
        "bos_token_id": 1, "eos_token_id": 2, "tie_word_embeddings": False, "rope_theta": 10000.0,
        "attention_bias": False, "attention_dropout": 0.0, "initializer_range": 0.02, "use_cache": True,
    }
    added = [{"id": i, "content": t, "single_word": False, "lstrip": False, "rstrip": False,
              "normalized": False, "special": True} for i, t in enumerate(_SPECIAL)]
    tokenizer = {
        "version": "1.0", "truncation": None, "padding": None, "added_tokens": added,
        "normalizer": {"type": "Sequence", "normalizers": [
            {"type": "Prepend", "prepend": "▁"},
            {"type": "Replace", "pattern": {"String": " "}, "content": "▁"}]},
        "pre_tokenizer": None,
        "post_processor": {
            "type": "TemplateProcessing",
            "single": [{"SpecialToken": {"id": bos, "type_id": 0}}, {"Sequence": {"id": "A", "type_id": 0}}],
            "pair": [{"SpecialToken": {"id": bos, "type_id": 0}}, {"Sequence": {"id": "A", "type_id": 0}},
                     {"SpecialToken": {"id": bos, "type_id": 1}}, {"Sequence": {"id": "B", "type_id": 1}}],
            "special_tokens": {bos: {"id": bos, "ids": [1], "tokens": [bos]}}},
        "decoder": {"type": "Sequence", "decoders": [
            {"type": "Replace", "pattern": {"String": "▁"}, "content": " "},
            {"type": "ByteFallback"}, {"type": "Fuse"}, {"type": "Strip", "content": " ", "start": 1, "stop": 0}]},
        "model": {"type": "BPE", "dropout": None, "unk_token": unk, "continuing_subword_prefix": None,
                  "end_of_word_suffix": None, "fuse_unk": True, "byte_fallback": True,
                  "vocab": {piece: n for n, piece in enumerate(vocab)}, "merges": []},
    }
    tok_config = {"tokenizer_class": "LlamaTokenizer", "bos_token": bos, "eos_token": eos,
                  "unk_token": unk, "pad_token": None, "add_bos_token": True, "add_eos_token": False,
                  "clean_up_tokenization_spaces": False, "legacy": False, "model_max_length": 2048}
    return {
        "config.json": json.dumps(config).encode(),
        "model.safetensors": _weights(),
        "tokenizer.json": json.dumps(tokenizer, ensure_ascii=False).encode(),
        "tokenizer_config.json": json.dumps(tok_config).encode(),
        "special_tokens_map.json": json.dumps({"bos_token": bos, "eos_token": eos, "unk_token": unk}).encode(),
    }


def _role(ctx, iam, prefix: str, trust_statement: dict, policy_name: str, policy: dict) -> tuple:
    """A tagged role with one inline policy, both torn down at the end; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust_statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=policy_name, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda n=name, p=policy_name: iam.delete_role_policy(RoleName=n, PolicyName=p),
            "NoSuchEntity",
        )
    )
    return name, arn


def _own_models(bedrock, model_name: str) -> list:
    found, token = [], None
    while True:
        page = bedrock.list_imported_models(nameContains=model_name, **({"nextToken": token} if token else {}))
        found += [m for m in page["modelSummaries"] if m["modelName"] == model_name]
        token = page.get("nextToken")
        if not token:
            return found


def _settle_and_remove(ctx, bedrock, job_arn: str, model_name: str) -> None:
    """Wait for the import job to end, then delete the model it imported, if any."""
    end = time.monotonic() + _budget_s(ctx, 900.0)
    pause = 2.0
    while bedrock.get_model_import_job(jobIdentifier=job_arn)["status"] == "InProgress":
        if time.monotonic() > end:
            raise AssertionError("the import job was still InProgress at the end of its cleanup wait")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    for model in _own_models(bedrock, model_name):
        try:
            bedrock.delete_imported_model(modelIdentifier=model["modelArn"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _submit(bedrock, **request) -> dict:
    """CreateModelImportJob, retried only while Bedrock cannot yet assume the new service role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return bedrock.create_model_import_job(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] in ("AccessDeniedException", "ValidationException") and (
                "role" in err.get("Message", "").lower()
            )
            if not pending or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _lister(ctx, role_arn: str):
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    creds = out["Credentials"]
    client = ctx.client(
        "bedrock",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    return client, out["AssumedRoleUser"]["Arn"]


def _listing_until(ctx, lister, model_name: str, want_present: bool) -> list:
    """The lister's own-name listing once it holds the model (or no longer does)."""
    end = time.monotonic() + _budget_s(ctx, 180.0)
    pause = 1.0
    while True:
        try:
            got = _own_models(lister, model_name)
            if bool(got) == want_present:
                return got
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
        if time.monotonic() > end:
            raise AssertionError(f"the lister's ListImportedModels never settled to present={want_present}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A model imported from S3 through a Bedrock service role is listed by ListImportedModels with
    its modelName and the job's importedModelArn to a role allowed only that action, which is
    refused GetImportedModel with AccessDeniedException, and drops off the list once deleted.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-customization-import-model-job.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = ctx.unique_name("sim2real-xsvc-imp-").lower()
    if ctx.region == "us-east-1":  # CreateBucket refuses a us-east-1 LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key, body in _checkpoint_files().items():
        s3.put_object(Bucket=bucket, Key=_PREFIX + key, Body=body)

    _, service_arn = _role(
        ctx, iam, "sim2real-xsvc-impsvc-",
        {
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        },
        "checkpoint-read",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}",
                 "Condition": {"StringLike": {"s3:prefix": [f"{_PREFIX}*"]}}},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{_PREFIX}*"},
            ],
        },
    )
    lister_name, lister_arn = _role(
        ctx, iam, "sim2real-xsvc-implist-",
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "sts:AssumeRole"},
        _LIST_POLICY,
        {"Version": "2012-10-17",
         "Statement": [{"Effect": "Allow", "Action": "bedrock:ListImportedModels", "Resource": "*"}]},
    )

    job_name = ctx.unique_name("sim2real-xsvc-impjob-")
    model_name = ctx.unique_name("sim2real-xsvc-impmodel-")
    job_arn = _submit(
        bedrock,
        jobName=job_name,
        importedModelName=model_name,
        roleArn=service_arn,
        modelDataSource={"s3DataSource": {"s3Uri": f"s3://{bucket}/{_PREFIX}"}},
        jobTags=[{"key": "sim2real", "value": CHECK}],
        importedModelTags=[{"key": "sim2real", "value": CHECK}],
    )["jobArn"]
    ctx.on_cleanup(lambda a=job_arn, m=model_name: _settle_and_remove(ctx, bedrock, a, m))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{ctx.account}:model-import-job/[a-z0-9]{{12}}",
        job_arn,
    ), "CreateModelImportJob returned a jobArn without the model-import-job ARN shape"

    end = time.monotonic() + _budget_s(ctx, 1500.0)
    pause = 2.0
    while True:
        job = bedrock.get_model_import_job(jobIdentifier=job_arn)
        if job["status"] != "InProgress" or time.monotonic() > end:
            break
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    assert job["status"] == "Completed", (
        f"the import of the check's checkpoint ended {job['status']!r}: {job.get('failureMessage')!r}"
    )
    model_arn = job["importedModelArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{ctx.account}:imported-model/[a-z0-9]{{12}}",
        model_arn,
    ), "the completed job's importedModelArn lacks the imported-model ARN shape"

    lister, session_arn = _lister(ctx, lister_arn)
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{lister_name}/{_SESSION}", (
        "the assumed session ARN does not name the lister role and session"
    )
    listed = _listing_until(ctx, lister, model_name, True)
    assert [(m["modelName"], m["modelArn"]) for m in listed] == [(model_name, model_arn)], (
        f"ListImportedModels named {len(listed)} model(s) for the check's name, expected exactly the "
        "imported model with the job's importedModelArn"
    )

    try:
        leaked = lister.get_imported_model(modelIdentifier=model_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"GetImportedModel was allowed without bedrock:GetImportedModel: {leaked!r}")
    assert got == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: bedrock:GetImportedModel on resource: "
        f"{model_arn} because no identity-based policy allows the bedrock:GetImportedModel action",
    ), f"the lister's GetImportedModel got {got!r}"

    bedrock.delete_imported_model(modelIdentifier=model_arn)
    _listing_until(ctx, lister, model_name, False)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
