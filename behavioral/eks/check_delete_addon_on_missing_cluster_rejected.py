"""delete-addon-on-missing-cluster-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "delete-addon-on-missing-cluster-rejected"
GROUP = "addon-validation-ordering"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """DeleteAddon on a cluster that was never created is rejected, not answered as an idempotent
    success, with and without `preserve`; the cluster still does not exist afterward. A caller
    that treats any DeleteAddon error as advisory would otherwise read a broken delete as a no-op.
    """
    eks = ctx.client("eks")
    cluster = ctx.unique_name("sim2real-scn-efsfips-none-")

    # Positive control: the add-on name is a real catalog entry.
    listed = eks.describe_addon_versions(addonName=_ADDON)["addons"]
    assert [a["addonName"] for a in listed] == [_ADDON], f"catalog lookup returned {listed!r}"

    not_found = "The requested resource does not exist."
    plain = _error(lambda: eks.delete_addon(clusterName=cluster, addonName=_ADDON))
    assert plain == ("ResourceNotFoundException", not_found), f"delete on missing cluster gave {plain!r}"
    kept = _error(lambda: eks.delete_addon(clusterName=cluster, addonName=_ADDON,
                                            preserve=True))
    assert kept == ("ResourceNotFoundException", not_found), f"delete(preserve=True) on missing cluster gave {kept!r}"

    cluster_not_found = f"No cluster found for name: {cluster}."
    gone = _error(lambda: eks.describe_cluster(name=cluster))
    assert gone == ("ResourceNotFoundException", cluster_not_found), f"describe_cluster({cluster}) gave {gone!r}"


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
