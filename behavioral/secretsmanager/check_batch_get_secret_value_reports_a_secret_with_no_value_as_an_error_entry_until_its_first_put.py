"""batch-get-secret-value-reports-a-secret-with-no-value-as-an-error-entry-until-its-first-put."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-reports-a-secret-with-no-value-as-an-error-entry-until-its-first-put"
GROUP = "batch-retrieval"
SERVICES = ["secretsmanager"]
VERSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _batch(sm, ids: list[str]) -> tuple[dict, dict]:
    """({arn: value}, {secret id: (code, message)}) from one BatchGetSecretValue call."""
    answer = sm.batch_get_secret_value(SecretIdList=ids)
    assert "NextToken" not in answer, f"two ids answered with a further page: {answer!r}"
    values = {v["ARN"]: v.get("SecretString") for v in answer["SecretValues"]}
    errors = {e["SecretId"]: (e.get("ErrorCode"), e.get("Message")) for e in answer["Errors"]}
    return values, errors


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetSecretValue serves a secret with a value and reports one created without a value as a
    ResourceNotFoundException error entry; after its first PutSecretValue the same batch serves both.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html
    """
    sm = ctx.client("secretsmanager")
    tagging = [{"Key": "sim2real", "Value": CHECK}]

    filled_name = ctx.unique_name("sim2real-smbatch-")
    filled = sm.create_secret(Name=filled_name, SecretString="ready-value", Tags=tagging)
    ctx.on_cleanup(_teardown(
        lambda a=filled["ARN"]: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    empty_name = ctx.unique_name("sim2real-smbatch-")
    empty = sm.create_secret(Name=empty_name, Tags=tagging)
    ctx.on_cleanup(_teardown(
        lambda a=empty["ARN"]: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    assert "VersionId" not in empty, f"a secret created with no value minted a version: {empty!r}"
    for name, made in ((filled_name, filled), (empty_name, empty)):
        assert re.fullmatch(
            rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
            rf"{re.escape(name)}-[A-Za-z0-9]{{6}}", made["ARN"]), (
            f"CreateSecret returned ARN {made['ARN']!r} for {name!r}"
        )
    assert filled["ARN"] != empty["ARN"], f"both secrets were answered with one ARN {filled['ARN']!r}"

    values, errors = _batch(sm, [filled["ARN"], empty["ARN"]])
    assert values == {filled["ARN"]: "ready-value"}, (
        f"the batch served {sorted(values.values())!r} for {len(values)} secret(s)"
    )
    expected = (
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret value for staging label: AWSCURRENT",
    )
    assert errors == {empty["ARN"]: expected}, f"the batch reported errors {errors!r}"

    put = sm.put_secret_value(SecretId=empty["ARN"], SecretString="first-put-value")
    assert VERSION_ID.fullmatch(put["VersionId"]), (
        f"PutSecretValue returned version id {put['VersionId']!r}"
    )
    want = {filled["ARN"]: "ready-value", empty["ARN"]: "first-put-value"}
    for _ in range(10):  # the first version may reach the batch read a moment later
        values, errors = _batch(sm, [filled["ARN"], empty["ARN"]])
        if values == want:
            break
        time.sleep(1)
    assert (values, errors) == (want, {}), (
        f"after the first put the batch served {sorted(values.values())!r} with errors {errors!r}"
    )
    for attempt in range(10):  # a single read may lag the batch read that already served it
        try:
            single = sm.get_secret_value(SecretId=empty["ARN"])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(1)
    assert single["VersionId"] == put["VersionId"], (
        "GetSecretValue returned a different version than the first put minted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
