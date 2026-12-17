"""describe-key-pairs-dry-run-answers-dry-run-operation-without-reading-keys."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-key-pairs-dry-run-answers-dry-run-operation-without-reading-keys"
GROUP = "key-pairs"
SERVICES = ["ec2"]

_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected an error response, but the call succeeded: {result!r}")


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


def _named(ec2, name: str) -> list:
    """Key names DescribeKeyPairs returns for ``name``; empty when it answers not-found."""
    try:
        return [k["KeyName"] for k in ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidKeyPair.NotFound":
            return []
        raise


def _settles_to(read, want, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``; raise naming the last value when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeKeyPairs with DryRun answers DryRunOperation, not a key set, whether the named key
    pair exists or was deleted, while the same request without DryRun returns or refuses it.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kpdry-")

    created = ec2.create_key_pair(
        KeyName=name,
        KeyType="ed25519",
        TagSpecifications=[{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": "dry-run"}]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyName=name), "InvalidKeyPair.NotFound"))
    assert created["KeyName"] == name, f"CreateKeyPair named {created['KeyName']!r}, expected {name!r}"

    _settles_to(lambda: _named(ec2, name), [name], "DescribeKeyPairs for the created key pair")

    got_code, got_msg = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[name], DryRun=True))
    assert (got_code, got_msg) == _DRY_RUN, f"a dry-run DescribeKeyPairs of an existing key pair answered {(got_code, got_msg)!r}"

    by_id_code, by_id_msg = _refusal(
        lambda: ec2.describe_key_pairs(KeyPairIds=[created["KeyPairId"]], DryRun=True)
    )
    assert (by_id_code, by_id_msg) == _DRY_RUN, f"a dry-run DescribeKeyPairs by key pair id answered {(by_id_code, by_id_msg)!r}"

    real = ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]
    assert [(k["KeyName"], k["KeyPairId"]) for k in real] == [(name, created["KeyPairId"])], (
        f"the same request without DryRun must return the key pair, got {len(real)} entr(y/ies)"
    )
    assert real[0]["KeyFingerprint"] == created["KeyFingerprint"], (
        "the described fingerprint must equal the one CreateKeyPair returned"
    )

    ec2.delete_key_pair(KeyName=name)
    _settles_to(lambda: _named(ec2, name), [], "DescribeKeyPairs after the key pair is deleted")
    missing_code, missing_msg = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[name]))
    assert (missing_code, missing_msg) == ("InvalidKeyPair.NotFound", f"The key pair '{name}' does not exist"), (
        f"describing the deleted key pair answered {(missing_code, missing_msg)!r}"
    )
    dry_missing_code, dry_missing_msg = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[name], DryRun=True))
    assert (dry_missing_code, dry_missing_msg) == _DRY_RUN, (
        f"a dry run naming the deleted key pair answered {(dry_missing_code, dry_missing_msg)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
