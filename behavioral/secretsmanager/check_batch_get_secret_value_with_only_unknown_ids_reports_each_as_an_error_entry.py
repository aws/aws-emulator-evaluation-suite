"""batch-get-secret-value-with-only-unknown-ids-reports-each-as-an-error-entry."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-with-only-unknown-ids-reports-each-as-an-error-entry"
GROUP = "batch-retrieval"
SERVICES = ["secretsmanager"]

_NOT_FOUND = "Secrets Manager can't find the specified secret."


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _batch_once_served(sm, ids: list[str], name: str, budget_s: float = 60.0) -> dict:
    """The first batch answer that serves ``name``: a just-created secret may lag the read."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = sm.batch_get_secret_value(SecretIdList=ids)
        if any(v["Name"] == name for v in answer["SecretValues"]):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{name!r} was never served within {budget_s}s; last {answer!r}")
        time.sleep(1)


def _error_rows(answer) -> list[tuple[str, str, str]]:
    return sorted((e["SecretId"], e["ErrorCode"], e["Message"]) for e in answer["Errors"])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch read naming only secrets that do not exist answers 200 with no values and one
    ResourceNotFoundException entry per id; creating one of them makes the same batch serve it.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html
    """
    sm = ctx.client("secretsmanager")
    first = ctx.unique_name("sim2real-bgsv-unknown-a-")
    second = ctx.unique_name("sim2real-bgsv-unknown-b-")

    answer = sm.batch_get_secret_value(SecretIdList=[first, second])
    assert answer["SecretValues"] == [], (
        f"no requested secret exists, yet SecretValues was {answer['SecretValues']!r}"
    )
    rows = _error_rows(answer)
    assert rows == sorted([
        (first, "ResourceNotFoundException", _NOT_FOUND),
        (second, "ResourceNotFoundException", _NOT_FOUND),
    ]), f"expected one not-found entry for each unknown id, got {rows!r}"

    # The single-secret read of the same id is a refusal of the whole call.
    code, message = _refusal(lambda: sm.get_secret_value(SecretId=first))
    assert (code, message) == ("ResourceNotFoundException", _NOT_FOUND), (
        f"GetSecretValue on an unknown id answered {code!r} / {message!r}"
    )

    created = sm.create_secret(
        Name=first, SecretString="now-present", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda arn=created["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    again = _batch_once_served(sm, [first, second], first)
    served = [(v["Name"], v["ARN"], v.get("SecretString")) for v in again["SecretValues"]]
    assert served == [(first, created["ARN"], "now-present")], (
        f"after creating {first!r} the batch should serve exactly it, served {served!r}"
    )
    assert again["SecretValues"][0]["VersionId"] == created["VersionId"], (
        f"the served VersionId {again['SecretValues'][0].get('VersionId')!r} is not the version "
        f"CreateSecret returned {created['VersionId']!r}"
    )
    rows = _error_rows(again)
    assert rows == [(second, "ResourceNotFoundException", _NOT_FOUND)], (
        f"only the id still unknown should be reported, got {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
