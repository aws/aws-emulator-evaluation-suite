"""untag-resource-tag-key-longer-than-128-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-longer-than-128-rejected"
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


def _tag_keys(sm, secret_id: str) -> set[str]:
    return {t["Key"] for t in sm.describe_secret(SecretId=secret_id).get("Tags", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource removes a tag by its 128-character key, and a key list holding one
    129-character key is refused whole: no key in that list is removed.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smutag-")
    long_key = "owner-" + "k" * 122
    spare_key = "team-" + "t" * 123
    sm.create_secret(
        Name=name,
        SecretString="tagged",
        Tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": long_key, "Value": "kept-until-untagged"},
            {"Key": spare_key, "Value": "survives-refusal"},
        ],
    )
    ctx.on_cleanup(lambda: _drop_secret(sm, name))
    assert _tag_keys(sm, name) == {"sim2real", long_key, spare_key}, (
        f"the secret must carry its three tags, got {len(_tag_keys(sm, name))}"
    )

    over_key = spare_key + "x"
    got = _refused(lambda: sm.untag_resource(SecretId=name, TagKeys=[spare_key, over_key]))
    listed = f"[{spare_key}, {over_key}]"
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{listed[:64]} ...' at 'tagKeys' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 128, "
        "Member must have length greater than or equal to 1]",
    )
    assert got == expected, f"a 129-character tag key must be refused as {expected!r}, got {got!r}"
    after_refusal = _tag_keys(sm, name)
    assert after_refusal == {"sim2real", long_key, spare_key}, (
        f"the refused untag must remove nothing; spare key present: {spare_key in after_refusal!r}, "
        f"{len(after_refusal)} key(s) left"
    )

    sm.untag_resource(SecretId=name, TagKeys=[long_key])
    remaining = _tag_keys(sm, name)
    assert remaining == {"sim2real", spare_key}, (
        f"untagging the 128-character key must remove only it; long key present: {long_key in remaining!r}, "
        f"{len(remaining)} key(s) left"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
