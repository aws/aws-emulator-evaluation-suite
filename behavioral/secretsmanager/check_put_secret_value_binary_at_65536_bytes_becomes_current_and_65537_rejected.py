"""put-secret-value-binary-at-65536-bytes-becomes-current-and-65537-rejected."""
from __future__ import annotations

import hashlib
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-secret-value-binary-at-65536-bytes-becomes-current-and-65537-rejected"
GROUP = "put-value-bounds"
SERVICES = ["secretsmanager"]

_MAX_BYTES = 65536
_OVER_LIMIT = (
    "ValidationException",
    "1 validation error detected: Value at 'secretBinary' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_MAX_BYTES}",
)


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


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _payload(label: str, size: int) -> bytes:
    """``size`` deterministic pseudo-random bytes keyed by ``label``."""
    return hashlib.shake_256(label.encode()).digest(size)


def _fp(data: bytes) -> str:
    """Length and a short hash, so a mismatch is reported without the secret bytes."""
    return f"{len(data)} bytes sha256:{hashlib.sha256(data).hexdigest()[:12]}"


def _stages(sm, secret_id: str) -> dict[str, list[str]]:
    """VersionId -> sorted staging labels over every page, unlabeled versions included."""
    out: dict[str, list[str]] = {}
    kwargs = {"SecretId": secret_id, "IncludeDeprecated": True}
    while True:
        page = sm.list_secret_version_ids(**kwargs)
        for v in page["Versions"]:
            out[v["VersionId"]] = sorted(v.get("VersionStages", []))
        token = page.get("NextToken")
        if not token:
            return out
        kwargs["NextToken"] = token


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """PutSecretValue stores a 65536-byte SecretBinary as the new AWSCURRENT version, byte for
    byte, moving the seed to AWSPREVIOUS; 65537 bytes is refused, adds no version and leaves its
    ClientRequestToken free for a later legal put.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-put-binmax-")
    seed = _payload(name + "/seed", 48)
    at_limit = _payload(name + "/limit", _MAX_BYTES)
    over = _payload(name + "/over", _MAX_BYTES + 1)
    after = _payload(name + "/after", _MAX_BYTES)

    made = sm.create_secret(
        Name=name, SecretBinary=seed, Description="sim2real binary put bound",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: sm.delete_secret(SecretId=n, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    seed_version = made["VersionId"]
    assert str(uuid.UUID(seed_version)) == seed_version, (
        f"the seed version id is not a lowercase UUID: {len(seed_version)} chars"
    )
    arn_shape = rf"arn:aws[a-z-]*:secretsmanager:{re.escape(sm.meta.region_name)}:\d{{12}}:secret:"
    assert re.fullmatch(arn_shape + re.escape(name) + r"-[A-Za-z0-9]{6}", made["ARN"]), (
        "the created secret's ARN is not its name with a 6-character suffix in this Region"
    )

    limit_token = str(uuid.uuid4())
    put = sm.put_secret_value(SecretId=name, SecretBinary=at_limit, ClientRequestToken=limit_token)
    assert put["VersionId"] == limit_token, (
        f"the new version id is not the request token: got a {len(put['VersionId'])}-char id"
    )
    assert put["VersionStages"] == ["AWSCURRENT"], (
        f"the 65536-byte version carries stages {put['VersionStages']!r}, expected ['AWSCURRENT']"
    )

    current = sm.get_secret_value(SecretId=name)
    assert current["VersionId"] == limit_token, "AWSCURRENT does not resolve to the put version"
    assert current["SecretBinary"] == at_limit, (
        f"current value is {_fp(current['SecretBinary'])}, expected {_fp(at_limit)}"
    )
    assert "SecretString" not in current, "a binary version was also served a SecretString"
    previous = sm.get_secret_value(SecretId=name, VersionStage="AWSPREVIOUS")
    assert previous["VersionId"] == seed_version, "AWSPREVIOUS does not resolve to the seed version"
    assert previous["SecretBinary"] == seed, (
        f"AWSPREVIOUS value is {_fp(previous['SecretBinary'])}, expected {_fp(seed)}"
    )

    over_token = str(uuid.uuid4())
    got = _refused(
        lambda: sm.put_secret_value(SecretId=name, SecretBinary=over, ClientRequestToken=over_token)
    )
    assert got == _OVER_LIMIT, f"a {_MAX_BYTES + 1}-byte SecretBinary was refused with {got!r}"

    want = {seed_version: ["AWSPREVIOUS"], limit_token: ["AWSCURRENT"]}
    stages = _stages(sm, name)
    assert stages == want, (
        f"after the refused put the versions are {sorted(stages.values())!r} over {len(stages)} "
        f"ids, expected seed AWSPREVIOUS and the 65536-byte version AWSCURRENT"
    )
    still = sm.get_secret_value(SecretId=name)
    assert still["SecretBinary"] == at_limit, (
        f"current value changed to {_fp(still['SecretBinary'])} after the refused put"
    )

    # The refused request stored nothing under its token, so the same token takes new content.
    reused = sm.put_secret_value(SecretId=name, SecretBinary=after, ClientRequestToken=over_token)
    assert reused["VersionId"] == over_token, "reusing the refused token did not mint that version"
    latest = sm.get_secret_value(SecretId=name)
    assert (latest["VersionId"], latest["SecretBinary"]) == (over_token, after), (
        f"AWSCURRENT after the token reuse is {_fp(latest['SecretBinary'])}, expected {_fp(after)}"
    )
    final = _stages(sm, name)
    assert final == {seed_version: [], limit_token: ["AWSPREVIOUS"], over_token: ["AWSCURRENT"]}, (
        f"after the third put the stage map is {sorted(final.values())!r}, expected the "
        f"65536-byte version AWSPREVIOUS, the new one AWSCURRENT and the seed unlabeled"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
