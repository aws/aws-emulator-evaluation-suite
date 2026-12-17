"""snapshot-block-public-access-off-enum-state-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-block-public-access-off-enum-state-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

# The operation's request bucket holds one token and refills slowly, so throttled calls back off.
_RETRIES = Config(retries={"mode": "standard", "max_attempts": 8})


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


_UNBLOCKED = ("Value 'unblocked' for State is not valid. "
              "Please use the DisableSnapshotBlockPublicAccess operation to turn off Block Public Access.")


def _invalid_state(value: str) -> str:
    return (f"Value '{value}' for State is not valid. "
            "Valid values are 'block-all-sharing' and 'block-new-sharing'.")


def _restore(ec2, prior: str) -> None:
    """Put the Region's setting back to ``prior`` if a call changed it."""
    if ec2.get_snapshot_block_public_access_state()["State"] == prior:
        return
    if prior == "unblocked":
        ec2.disable_snapshot_block_public_access()
    else:
        ec2.enable_snapshot_block_public_access(State=prior)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:ebs-snapshot-block-public-access")
def run(ctx) -> None:
    """EnableSnapshotBlockPublicAccess refuses 'unblocked' and a State outside the enum with
    InvalidRequest, and the Region's block public access state stays what it was.
    """
    ec2 = ctx.client("ec2", config=_RETRIES)
    prior = ec2.get_snapshot_block_public_access_state()["State"]
    ctx.on_cleanup(lambda: _restore(ec2, prior))

    # Positive control without changing the setting: DryRun answers before anything is stored.
    code, message = _refusal(
        lambda: ec2.enable_snapshot_block_public_access(State="block-new-sharing", DryRun=True)
    )
    assert code == "DryRunOperation", f"a DryRun with State 'block-new-sharing' gave {code!r}"
    assert message == "Request would have succeeded, but DryRun flag is set.", f"DryRun said {message!r}"

    code, message = _refusal(lambda: ec2.enable_snapshot_block_public_access(State="block-some-sharing"))
    assert (code, message) == ("InvalidRequest", _invalid_state("block-some-sharing")), (
        f"State 'block-some-sharing' gave {code!r}: {message!r}"
    )

    code, message = _refusal(lambda: ec2.enable_snapshot_block_public_access(State="unblocked"))
    assert (code, message) == ("InvalidRequest", _UNBLOCKED), (
        f"State 'unblocked' gave {code!r}: {message!r}"
    )

    after = ec2.get_snapshot_block_public_access_state()["State"]
    assert after == prior, f"the refused calls moved the state from {prior!r} to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
