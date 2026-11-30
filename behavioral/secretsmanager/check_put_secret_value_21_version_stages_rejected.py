"""put-secret-value-21-version-stages-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-secret-value-21-version-stages-rejected"
GROUP = "version-stage-count"
SERVICES = ["secretsmanager"]

_STAGE_LIMIT = 20


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _forget(sm, secret_id: str):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _stage_map(sm, arn: str) -> dict[str, set[str]]:
    """VersionId -> staging labels, over every page of ListSecretVersionIds."""
    found: dict[str, set[str]] = {}
    kwargs = {"SecretId": arn}
    while True:
        page = sm.list_secret_version_ids(**kwargs)
        for v in page["Versions"]:
            found[v["VersionId"]] = set(v.get("VersionStages", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutSecretValue attaches 20 custom staging labels to a new version and refuses 21, storing no
    version for the refused token; AWSCURRENT stays on the first value throughout.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-stagecount-")
    first = sm.create_secret(
        Name=name, SecretString="first-value", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    arn = first["ARN"]
    ctx.on_cleanup(_forget(sm, arn))

    twenty = [f"edge-{i:02d}" for i in range(_STAGE_LIMIT)]
    second_token = str(uuid.uuid4())
    second = sm.put_secret_value(
        SecretId=arn, SecretString="second-value", ClientRequestToken=second_token,
        VersionStages=twenty,
    )
    assert second["VersionId"] == second_token, "the new version does not carry the request token"
    assert sorted(second["VersionStages"]) == twenty, (
        f"PutSecretValue echoed {sorted(second['VersionStages'])!r}, expected the {_STAGE_LIMIT} labels"
    )

    twenty_one = [f"over-{i:02d}" for i in range(_STAGE_LIMIT + 1)]
    third_token = str(uuid.uuid4())
    got = _refusal(lambda: sm.put_secret_value(
        SecretId=arn, SecretString="third-value", ClientRequestToken=third_token,
        VersionStages=twenty_one,
    ))
    # The message quotes the list rendering cut to its first 64 characters.
    rendered = "[" + ", ".join(twenty_one)
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{rendered[:64]} ...' at 'versionStages' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_STAGE_LIMIT}",
    )
    assert got == want, f"{_STAGE_LIMIT + 1} staging labels gave {got!r}, expected {want!r}"

    missing = _refusal(lambda: sm.get_secret_value(SecretId=arn, VersionId=third_token))
    assert missing == (
        "ResourceNotFoundException",
        f"Secrets Manager can't find the specified secret value for VersionId: {third_token}",
    ), f"the refused version is readable or answers differently: {missing!r}"

    stages = _stage_map(sm, arn)
    assert set(stages) == {first["VersionId"], second_token}, (
        f"expected exactly the two accepted versions, found {len(stages)} version(s)"
    )
    assert stages[second_token] == set(twenty), (
        f"the second version holds {sorted(stages[second_token])!r}, expected the {_STAGE_LIMIT} labels"
    )
    assert stages[first["VersionId"]] == {"AWSCURRENT"}, (
        f"the first version holds {sorted(stages[first['VersionId']])!r}, expected only AWSCURRENT"
    )

    current = sm.get_secret_value(SecretId=arn)["SecretString"]
    by_label = sm.get_secret_value(SecretId=arn, VersionStage=twenty[-1])["SecretString"]
    assert (current, by_label) == ("first-value", "second-value"), (
        f"AWSCURRENT reads {current!r} and {twenty[-1]!r} reads {by_label!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
