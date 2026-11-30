"""put-secret-value-client-request-token-longer-than-sixty-four-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-secret-value-client-request-token-longer-than-sixty-four-rejected"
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


def _version_ids(sm, secret_id: str) -> set[str]:
    seen: set[str] = set()
    kwargs = {"SecretId": secret_id, "IncludeDeprecated": True}
    while True:
        page = sm.list_secret_version_ids(**kwargs)
        seen.update(v["VersionId"] for v in page["Versions"])
        if not page.get("NextToken"):
            return seen
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """PutSecretValue takes a ClientRequestToken of 32 and of 64 characters as the new VersionId,
    and refuses one of 65 characters without adding a version or moving AWSCURRENT.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smput-tok-")
    created = sm.create_secret(
        Name=name, SecretString="first-value", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: _drop_secret(sm, name))
    seed_version = created["VersionId"]

    shortest = "s" * 32
    put_short = sm.put_secret_value(SecretId=name, SecretString="second-value", ClientRequestToken=shortest)
    assert put_short["VersionId"] == shortest, (
        f"a 32-character token must become the VersionId, got {put_short['VersionId']!r}"
    )

    longest = "L" * 64
    put_long = sm.put_secret_value(SecretId=name, SecretString="third-value", ClientRequestToken=longest)
    assert put_long["VersionId"] == longest, (
        f"a 64-character token must become the VersionId, got {put_long['VersionId']!r}"
    )

    over = "X" * 65
    got = _refused(lambda: sm.put_secret_value(SecretId=name, SecretString="fourth-value", ClientRequestToken=over))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over[:64]} ...' at 'clientRequestToken' "
        "failed to satisfy constraint: Member must have length less than or equal to 64",
    )
    assert got == expected, f"a 65-character token must be refused as {expected!r}, got {got!r}"

    versions = _version_ids(sm, name)
    assert versions == {seed_version, shortest, longest}, (
        f"the refused put must add no version; the secret holds {len(versions)} version id(s), "
        f"including the refused token: {over in versions!r}"
    )
    current = sm.get_secret_value(SecretId=name)
    assert (current["VersionId"], current["SecretString"]) == (longest, "third-value"), (
        f"AWSCURRENT must stay on the 64-character version with 'third-value', "
        f"got a {len(current['VersionId'])}-character version holding {current['SecretString']!r}"
    )
    pinned = sm.get_secret_value(SecretId=name, VersionId=shortest)
    assert pinned["SecretString"] == "second-value", (
        f"the 32-character version must keep its value, got {pinned['SecretString']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
