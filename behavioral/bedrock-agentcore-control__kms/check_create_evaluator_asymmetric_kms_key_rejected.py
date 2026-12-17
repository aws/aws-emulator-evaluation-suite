"""create-evaluator-asymmetric-kms-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-evaluator-asymmetric-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_JUDGE_MODEL = "amazon.nova-lite-v1:0"
_INSTRUCTIONS = "Judge whether the reply answers the question asked.\n\nContext: {context}"


def _config() -> dict:
    return {
        "llmAsAJudge": {
            "instructions": _INSTRUCTIONS,
            "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": _JUDGE_MODEL}},
            "ratingScale": {
                "categorical": [
                    {"label": "Answered", "definition": "The reply addresses the question."},
                    {"label": "Missed", "definition": "The reply ignores the question."},
                ]
            },
        }
    }


def _evaluator_name(ctx, stem: str) -> str:
    raw = ctx.unique_name(stem).replace("-", "_")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:48]


def _new_key(ctx, kms, spec: str) -> str:
    """A customer managed key of ``spec`` whose scheduled deletion is the last cleanup step."""
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Description=CHECK,
        Tags=[{"TagKey": "purpose", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return meta["Arn"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_evaluator(bac, evaluator_id: str) -> None:
    """Delete the evaluator and wait until a read no longer finds it."""
    try:
        bac.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            bac.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator {evaluator_id!r} still readable 120 s after delete")
        time.sleep(2)


def _create(ctx, bac, name: str, key_arn: str) -> str:
    created = bac.create_evaluator(
        evaluatorName=name,
        evaluatorConfig=_config(),
        level="TRACE",
        kmsKeyArn=key_arn,
        tags={"purpose": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda e=evaluator_id: _delete_evaluator(bac, e))
    return evaluator_id


def _refusal(ctx, bac, name: str, key_arn: str) -> tuple[str, str]:
    """The (code, message) refusing the create; an accepted create is torn down and raises."""
    try:
        evaluator_id = _create(ctx, bac, name, key_arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateEvaluator accepted an asymmetric key and made {evaluator_id!r}")


def _poll_status(bac, evaluator_id: str) -> dict:
    deadline = time.monotonic() + 180
    while True:
        got = bac.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still {got['status']!r} after 180 s")
        time.sleep(2)


def _listed_names(bac) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"maxResults": 100}
    while True:
        page = bac.list_evaluators(**kwargs)
        names.update(e["evaluatorName"] for e in page["evaluators"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateEvaluator encrypts with a symmetric customer managed key, but refuses an RSA
    encryption key for the same request, and no evaluator of the refused name exists.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")

    symmetric_arn = _new_key(ctx, kms, "SYMMETRIC_DEFAULT")
    rsa_arn = _new_key(ctx, kms, "RSA_2048")
    rsa_spec = kms.describe_key(KeyId=rsa_arn)["KeyMetadata"]["KeySpec"]
    assert rsa_spec == "RSA_2048", f"the asymmetric key reports KeySpec {rsa_spec!r}"

    control_name = _evaluator_name(ctx, "sym")
    control_id = _create(ctx, bac, control_name, symmetric_arn)
    control = _poll_status(bac, control_id)
    assert control["status"] == "ACTIVE", f"symmetric-key evaluator ended {control['status']!r}"
    assert control.get("kmsKeyArn") == symmetric_arn, (
        f"GetEvaluator kmsKeyArn is {control.get('kmsKeyArn')!r}, not the symmetric key"
    )
    judge = control["evaluatorConfig"]["llmAsAJudge"]
    assert judge["instructions"] == _INSTRUCTIONS, (
        f"instructions read back as {judge['instructions']!r}"
    )

    refused_name = _evaluator_name(ctx, "rsa")
    got = _refusal(ctx, bac, refused_name, rsa_arn)
    assert got == ("ValidationException", "Only symmetric KMS keys are supported"), f"asymmetric key refusal was {got!r}"

    listed = _listed_names(bac)
    assert control_name in listed, f"ListEvaluators omits the control evaluator {control_name!r}"
    assert refused_name not in listed, (
        f"ListEvaluators shows {refused_name!r}, which CreateEvaluator refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
