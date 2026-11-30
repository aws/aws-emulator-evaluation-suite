"""create-secret-string-limit-counts-utf8-bytes-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-string-limit-counts-utf8-bytes-rejected"
GROUP = "limits"
SERVICES = ["secretsmanager"]

BYTE_CEILING = 65536
TWO_BYTE = "é"  # e-acute: one character, two bytes in UTF-8
GONE = "ResourceNotFoundException"


def _send_utf8(request, **_):
    """Carry non-ASCII text as raw UTF-8 in the JSON body rather than as \\u escapes."""
    request.data = json.dumps(json.loads(request.data), ensure_ascii=False).encode("utf-8")
    request.headers["Content-Length"] = str(len(request.data))


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _purge(sm, arn: str) -> None:
    """Force-delete one secret, then poll DescribeSecret until it is gone."""
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != GONE:
            raise
    for _ in range(30):
        try:
            sm.describe_secret(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == GONE:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"secret {arn} still described 60 s after ForceDeleteWithoutRecovery")


def _store(ctx, sm, name: str, value: str) -> dict:
    out = sm.create_secret(Name=name, SecretString=value, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda arn=out["ARN"]: _purge(sm, arn))
    return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """The 65536 SecretString ceiling counts UTF-8 bytes: 32769 two-byte characters are refused
    with LimitExceededException, while 32769 characters totalling 65536 bytes are stored intact.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/reference_secret_json_structure.html
    """
    sm = ctx.client("secretsmanager")
    sm.meta.events.register("before-sign.secrets-manager.CreateSecret", _send_utf8)
    # SDK retry modes treat LimitExceededException as a throttle; send the refused request once.
    once = ctx.client("secretsmanager", config=Config(retries={"total_max_attempts": 1}))
    once.meta.events.register("before-sign.secrets-manager.CreateSecret", _send_utf8)

    # Positive control: 32768 two-byte characters are exactly 65536 bytes.
    full = TWO_BYTE * (BYTE_CEILING // 2)
    assert len(full.encode("utf-8")) == BYTE_CEILING
    ok = _store(ctx, sm, ctx.unique_name("sim2real-behav-utf8cap-ok-"), full)
    back = sm.get_secret_value(SecretId=ok["ARN"])["SecretString"]
    assert back == full, (
        f"{len(full)} two-byte characters read back as {len(back)} characters, "
        f"sha256 {_sha(back)} vs {_sha(full)}"
    )

    # One more two-byte character: 32769 characters, far under 65536, but 65538 bytes.
    name = ctx.unique_name("sim2real-behav-utf8cap-over-")
    over = full + TWO_BYTE
    try:
        leaked = once.create_secret(
            Name=name, SecretString=over, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda arn=leaked["ARN"]: _purge(sm, arn))
        raise AssertionError(
            f"{len(over)} characters ({len(over.encode('utf-8'))} UTF-8 bytes) were accepted"
        )
    want = (
        "LimitExceededException",
        f"The secure secret must be between 1 and {BYTE_CEILING} bytes in size.",
    )
    assert refused == want, f"expected {want!r}, got {refused!r}"

    try:
        ghost = sm.describe_secret(SecretId=name)
    except ClientError as exc:
        absent = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"the refused create left a secret behind: {ghost.get('ARN')!r}")
    assert absent == GONE, f"DescribeSecret on the refused name answered {absent!r}, not {GONE}"

    # Same name, same 32769-character count, but one two-byte character swapped for two
    # one-byte ones: 65536 bytes, so it is accepted.
    fits = TWO_BYTE * (BYTE_CEILING // 2 - 1) + "ab"
    assert len(fits) == len(over) and len(fits.encode("utf-8")) == BYTE_CEILING
    created = _store(ctx, sm, name, fits)
    current = sm.get_secret_value(SecretId=name)
    assert current["VersionId"] == created["VersionId"], (
        f"AWSCURRENT is {current['VersionId']!r}, not the created version {created['VersionId']!r}"
    )
    assert current["SecretString"] == fits, (
        f"stored {len(current['SecretString'])} characters, sha256 "
        f"{_sha(current['SecretString'])}, expected {len(fits)} sha256 {_sha(fits)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
