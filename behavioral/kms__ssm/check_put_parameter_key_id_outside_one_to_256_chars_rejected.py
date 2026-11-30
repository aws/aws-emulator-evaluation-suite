"""put-parameter-key-id-outside-one-to-256-chars-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-parameter-key-id-outside-one-to-256-chars-rejected"
GROUP = "parameter-store"
SERVICES = ["kms", "ssm"]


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
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was served: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SecureString accepts a KeyId of up to 256 characters, here an alias of exactly 256,
    and refuses 257 characters or an empty KeyId before any parameter is written.
    """
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")
    raw = ctx.client("ssm", config=Config(parameter_validation=False))

    key_id = kms.create_key(
        Description="sim2real parameter key-id length bound",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"
    ))
    stem = "alias/" + ctx.unique_name("sim2real-behav-kid-") + "-"
    alias = stem + "k" * (256 - len(stem))
    assert len(alias) == 256, f"the alias is {len(alias)} characters"
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    base = "/" + ctx.unique_name("sim2real-behav-kid-")
    kept, too_long, empty = f"{base}/kept", f"{base}/too-long", f"{base}/empty"
    for name in (kept, too_long, empty):
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))

    put = ssm.put_parameter(Name=kept, Value="cipher-me", Type="SecureString", KeyId=alias)
    assert put["Version"] == 1, f"the 256-character KeyId write produced {put!r}"
    plain = ssm.get_parameter(Name=kept, WithDecryption=True)["Parameter"]["Value"]
    assert plain == "cipher-me", f"decrypting through the 256-character alias gave {plain!r}"
    listed = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [kept]}]
    )["Parameters"]
    assert [m.get("KeyId") for m in listed] == [alias], (
        f"metadata recorded KeyIds {[m.get('KeyId') for m in listed]!r}, expected the alias"
    )

    longer = alias + "x"
    over = _refusal(lambda: ssm.put_parameter(
        Name=too_long, Value="cipher-me", Type="SecureString", KeyId=longer
    ))
    assert over == (
        "ValidationException",
        f"1 validation error detected: Value '{longer}' at 'keyId' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"a 257-character KeyId answered {over!r}"

    blank = _refusal(lambda: raw.put_parameter(
        Name=empty, Value="cipher-me", Type="SecureString", KeyId=""
    ))
    assert blank == (
        "ValidationException",
        "2 validation errors detected: Value '' at 'keyId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: ^([a-zA-Z0-9:/_-]+)$; "
        "Value '' at 'keyId' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty KeyId answered {blank!r}"

    batch = ssm.get_parameters(Names=[kept, too_long, empty])
    assert [p["Name"] for p in batch["Parameters"]] == [kept], (
        f"readable after the refusals: {[p['Name'] for p in batch['Parameters']]!r}"
    )
    assert sorted(batch["InvalidParameters"]) == sorted([too_long, empty]), (
        f"unresolved after the refusals: {batch['InvalidParameters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
