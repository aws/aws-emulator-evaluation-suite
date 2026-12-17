"""batch-get-secret-value-name-and-arn-of-one-secret-rejected-as-duplicates."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-name-and-arn-of-one-secret-rejected-as-duplicates"
GROUP = "batch-retrieval"
SERVICES = ["secretsmanager"]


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


def _make(ctx, sm, label: str, value: str) -> dict:
    name = ctx.unique_name(f"sim2real-bgsv-dup-{label}-")
    made = sm.create_secret(Name=name, SecretString=value, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda arn=made["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    return made


def _served(answer) -> list[tuple[str, str]]:
    return sorted((v["Name"], v.get("SecretString")) for v in answer["SecretValues"])


def _batch_all_served(sm, ids: list[str], budget_s: float = 60.0) -> dict:
    """The first batch answer serving every id: just-created secrets may lag the read."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = sm.batch_get_secret_value(SecretIdList=ids)
        if len(answer["SecretValues"]) == len(ids) or time.monotonic() > deadline:
            return answer
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetSecretValue refuses a list naming one secret by its name and by its ARN, in either
    order, with InvalidRequestException whose message names the later of the two ids as the
    duplicate, while a name beside another secret's ARN serves both values.
    """
    sm = ctx.client("secretsmanager")
    one = _make(ctx, sm, "one", "first-value")
    other = _make(ctx, sm, "other", "second-value")

    control = _batch_all_served(sm, [one["Name"], other["ARN"]])
    assert _served(control) == [(one["Name"], "first-value"), (other["Name"], "second-value")], (
        f"a name beside another secret's ARN should serve both, served {_served(control)!r}"
    )
    assert control["Errors"] == [], f"the control batch reported errors {control['Errors']!r}"

    by_arn = _batch_all_served(sm, [one["ARN"]])
    assert _served(by_arn) == [(one["Name"], "first-value")], (
        f"the ARN alone should serve its secret, served {_served(by_arn)!r}"
    )

    for order, ids in (
        ("name then ARN", [one["Name"], one["ARN"]]),
        ("ARN then name", [one["ARN"], one["Name"]]),
    ):
        code, message = _refusal(lambda ids=ids: sm.batch_get_secret_value(SecretIdList=ids))
        assert code == "InvalidRequestException", (
            f"the {order} of one secret in one list answered {code!r} / {message!r}"
        )
        assert message.startswith("Duplicate secret ID") and message.endswith("secret ID list."), (
            f"the {order} refusal does not report a duplicate secret ID: {message!r}"
        )
        # The id named is the later of the two; the name is part of the ARN, so the ARN's
        # presence or absence tells which one the message names.
        assert (one["Name"] in message, one["ARN"] in message) == (True, ids[1] == one["ARN"]), (
            f"the {order} refusal should name the later id, {ids[1]!r}, as the duplicate: {message!r}"
        )

    # The refused read left the secret's single version untouched.
    versions = sm.list_secret_version_ids(SecretId=one["ARN"])["Versions"]
    stages = [(v["VersionId"], sorted(v["VersionStages"])) for v in versions]
    assert stages == [(one["VersionId"], ["AWSCURRENT"])], (
        f"the secret's versions changed after a refused read: {stages!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
