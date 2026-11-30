"""update-addon-on-missing-cluster-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "update-addon-on-missing-cluster-rejected"
GROUP = "addon-validation-ordering"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """UpdateAddon on a missing cluster is ResourceNotFoundException for a schema-valid and a
    schema-invalid configuration document alike: the cluster is resolved before the document is
    validated, leaving no update record and no add-on behind across three read paths."""
    eks = ctx.client("eks")
    cluster = ctx.unique_name("sim2real-scn-efsfips-none-")

    # Positive control: the catalog knows the add-on, so a refusal is about the cluster.
    listed = eks.describe_addon_versions(addonName=_ADDON)["addons"]
    assert [a["addonName"] for a in listed] == [_ADDON], f"catalog lookup returned {listed!r}"

    not_found = "The requested resource does not exist."
    valid = _error(lambda: eks.update_addon(
        clusterName=cluster, addonName=_ADDON, configurationValues='{"useFIPS": true}',
        resolveConflicts="OVERWRITE"))
    assert valid == ("ResourceNotFoundException", not_found), f"update on missing cluster gave {valid!r}"
    invalid = _error(lambda: eks.update_addon(
        clusterName=cluster, addonName=_ADDON, configurationValues='{"useFIPS": "yes"}'))
    assert invalid == ("ResourceNotFoundException", not_found), (
        f"a schema-invalid update on missing cluster gave {invalid!r}; the cluster lookup must "
        f"precede configuration validation"
    )

    cluster_missing = f"No cluster found for name: {cluster}."
    for what, fn, want in (
        ("describe_addon", lambda: eks.describe_addon(clusterName=cluster, addonName=_ADDON), not_found),
        ("list_updates", lambda: eks.list_updates(name=cluster, addonName=_ADDON), cluster_missing),
        ("list_addons", lambda: eks.list_addons(clusterName=cluster), cluster_missing),
    ):
        got = _error(fn)
        assert got == ("ResourceNotFoundException", want), f"{what} on {cluster} after refusals gave {got!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
