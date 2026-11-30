"""batch-get-secret-value-secret-id-longer-than-2048-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-secret-id-longer-than-2048-rejected"
GROUP = "validation"
SERVICES = ["secretsmanager"]


def _drop_secret(sm, secret_id: str) -> None:
    try:
        sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A 2048-character entry in SecretIdList is reported as a per-secret error beside a served
    secret, while a 2049-character entry refuses the whole batch.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smids-")
    sm.create_secret(Name=name, SecretString="batch-served", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_secret(sm, name))

    # Ids that are never created: the lookup is what is graded, not a stored secret.
    at_limit = "sim2real-absent-".ljust(2048, "q")
    answer = sm.batch_get_secret_value(SecretIdList=[at_limit, name])
    served = [(v["Name"], v["SecretString"]) for v in answer["SecretValues"]]
    assert served == [(name, "batch-served")], f"the existing secret must be served alone, got {len(served)} value(s)"
    errors = [(e["SecretId"] == at_limit, e["ErrorCode"], e["Message"]) for e in answer["Errors"]]
    invalid_name = (
        "Invalid name. Must be a valid name containing alphanumeric characters, or any of the following: -/_+=.@!"
    )
    assert errors == [(True, "ValidationException", invalid_name)], (
        f"the 2048-character id must be reported as one per-secret invalid-name error, got {errors!r}"
    )

    over = at_limit + "q"
    got = _refused(lambda: sm.batch_get_secret_value(SecretIdList=[over, name]))
    # The message quotes the id list as text, cut at 64 characters.
    listed = f"[{over}, {name}]"
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{listed[:64]} ...' at 'secretIdList' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 2048, "
        "Member must have length greater than or equal to 1]",
    )
    assert got == expected, f"a 2049-character id must refuse the batch as {expected!r}, got {got!r}"

    alone = sm.batch_get_secret_value(SecretIdList=[name])
    assert [v["SecretString"] for v in alone["SecretValues"]] == ["batch-served"], (
        f"the secret must still be served after the refusal, got {len(alone['SecretValues'])} value(s)"
    )
    assert alone["Errors"] == [], f"a batch of the one existing secret must report no errors, got {alone['Errors']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
