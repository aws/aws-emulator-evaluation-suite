"""get-secret-value-version-stage-longer-than-256-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-secret-value-version-stage-longer-than-256-rejected"
GROUP = "version-stage-bounds"
SERVICES = ["secretsmanager"]

_STAGE_MAX = 256


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A staging label of exactly 256 characters can be attached and read through GetSecretValue,
    while a 257-character VersionStage is refused before any lookup and moves no label.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-stage-bound-")
    payload = "stage-bound-value"

    created = sm.create_secret(
        Name=name,
        SecretString=payload,
        Description="sim2real staging label length bound",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    version = created["VersionId"]

    at_limit = "q" * _STAGE_MAX
    sm.update_secret_version_stage(SecretId=arn, VersionStage=at_limit, MoveToVersionId=version)

    read = sm.get_secret_value(SecretId=arn, VersionStage=at_limit)
    assert read["SecretString"] == payload, "the 256-character label did not read back the value"
    assert read["VersionId"] == version, (
        f"the 256-character label resolved to a version of length {len(read['VersionId'])}, "
        "not the one it was attached to"
    )
    assert at_limit in read["VersionStages"], (
        f"read version carries labels of lengths {sorted(len(s) for s in read['VersionStages'])}, "
        f"expected one of {_STAGE_MAX}"
    )

    over = at_limit + "q"
    code, message = _refusal(lambda: sm.get_secret_value(SecretId=arn, VersionStage=over))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over[:64]} ...' at 'versionStage' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_STAGE_MAX}",
    )
    assert (code, message) == expected, f"a 257-character VersionStage gave {(code, message)!r}"

    code, message = _refusal(
        lambda: sm.update_secret_version_stage(
            SecretId=arn, VersionStage=over, MoveToVersionId=version
        )
    )
    assert (code, message) == expected, (
        f"attaching a 257-character label gave {(code, message)!r}, expected {expected!r}"
    )

    stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
    assert sorted(stages) == [version], f"the secret has {len(stages)} versions, expected 1"
    assert sorted(stages[version]) == sorted(["AWSCURRENT", at_limit]), (
        f"version labels have lengths {sorted(len(s) for s in stages[version])}, "
        f"expected AWSCURRENT and one label of {_STAGE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
