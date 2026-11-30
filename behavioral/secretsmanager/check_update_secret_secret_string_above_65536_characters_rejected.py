"""update-secret-secret-string-above-65536-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-secret-secret-string-above-65536-characters-rejected"
GROUP = "payload-bounds"
SERVICES = ["secretsmanager"]


def _payload(length: int, seed: str) -> str:
    block = f"{seed}:" + "".join(chr(ord("a") + i % 26) for i in range(97))
    return (block * (length // len(block) + 1))[:length]


def _purge(sm, secret_id: str):
    """Cleanup that force-deletes one secret; only a missing secret counts as already gone."""

    def purge() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return purge


def _rejected_with(call) -> tuple[str, str]:
    """The (code, message) pair a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _version_ids(sm, name: str) -> set[str]:
    """Every version id of the secret, following NextToken by hand (no paginator exists)."""
    found: set[str] = set()
    kwargs = {"SecretId": name}
    while True:
        page = sm.list_secret_version_ids(**kwargs)
        found.update(v["VersionId"] for v in page["Versions"])
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateSecret stores a 65536-character SecretString as the new current value, byte for byte,
    and refuses 65537 characters without creating a version or moving AWSCURRENT.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-strmax-")
    largest = _payload(65536, name)
    oversize = _payload(65537, name)

    first = sm.create_secret(
        Name=name, SecretString="small seed value", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_purge(sm, name))

    accepted = sm.update_secret(SecretId=name, SecretString=largest)
    assert accepted["VersionId"] != first["VersionId"], (
        f"a new value did not mint a new version: {accepted['VersionId']!r}"
    )

    current = sm.get_secret_value(SecretId=name)
    assert current["SecretString"] == largest, (
        f"65536-character value read back as {len(current['SecretString'])} characters"
    )
    assert current["VersionId"] == accepted["VersionId"], (
        "AWSCURRENT does not point at the version UpdateSecret returned"
    )

    code, message = _rejected_with(lambda: sm.update_secret(SecretId=name, SecretString=oversize))
    assert code == "ValidationException", f"65537-character value gave {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value at 'secretString' failed to satisfy constraint: "
        "Member must have length less than or equal to 65536"
    )
    assert message == expected, f"65537-character value message was {message!r}"

    after = sm.get_secret_value(SecretId=name)
    assert after["VersionId"] == accepted["VersionId"], (
        "AWSCURRENT moved off the 65536-character version after the refused update"
    )
    assert after["SecretString"] == largest, (
        f"current value changed to {len(after['SecretString'])} characters after the refusal"
    )
    versions = _version_ids(sm, name)
    want = {first["VersionId"], accepted["VersionId"]}
    assert versions == want, (
        f"the refused update changed the version set: {len(versions)} versions, "
        f"{len(versions - want)} unexpected"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
