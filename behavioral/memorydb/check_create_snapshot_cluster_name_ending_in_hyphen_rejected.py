"""create-snapshot-cluster-name-ending-in-hyphen-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-snapshot-cluster-name-ending-in-hyphen-rejected"
GROUP = "snapshots"
SERVICES = ["memorydb"]


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _drop_snapshot(mdb, name: str) -> None:
    """Delete a snapshot the refused request might have made; gone already is fine."""
    try:
        mdb.delete_snapshot(SnapshotName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "SnapshotNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSnapshot refuses a ClusterName that ends with a hyphen as an invalid value, while the
    same name without the hyphen passes that rule and is refused only as an unknown cluster.
    """
    mdb = ctx.client("memorydb")
    stem = ctx.unique_name("sim2real-mdbsnap-").lower()
    snapshot = f"{stem}-copy"
    hyphenated = f"{stem}-"
    ctx.on_cleanup(lambda s=snapshot: _drop_snapshot(mdb, s))

    code, message = _refusal(
        lambda: mdb.create_snapshot(
            ClusterName=hyphenated,
            SnapshotName=snapshot,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert (code, message) == (
        "InvalidParameterValueException",
        "Cluster name specified is not a valid identifier. Identifiers must begin with a letter;"
        " must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen or"
        " contain two consecutive hyphens.",
    ), f"a ClusterName ending with a hyphen was answered {code!r}: {message!r}"

    gone = _refusal(lambda: mdb.describe_snapshots(SnapshotName=snapshot))
    assert gone == ("SnapshotNotFoundFault", f"Snapshot with name {snapshot} not found"), (
        f"after the refused request DescribeSnapshots answered {gone!r}, not snapshot-not-found"
    )

    # The neighbour without the trailing hyphen passes the name rule and is looked up instead.
    control = _refusal(
        lambda: mdb.create_snapshot(
            ClusterName=stem,
            SnapshotName=snapshot,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert control == ("ClusterNotFoundFault", f"Cluster not found: {stem}"), (
        f"the same name without the hyphen was answered {control!r}, not cluster-not-found"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
