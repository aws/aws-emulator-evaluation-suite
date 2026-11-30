"""mbes-create-addon-on-a-missing-cluster-precedes-addon-and-resolveconflicts-validation."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mbes-create-addon-on-a-missing-cluster-precedes-addon-and-resolveconflicts-validation"
GROUP = "addon-validation-ordering"
SERVICES = ["eks"]

_CERT_MANAGER = "cert-manager"
_OPERATOR = "amazon-sagemaker-hyperpod-training-operator"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAddon on a missing cluster is ResourceNotFoundException even when the addonVersion or
    the resolveConflicts value is itself invalid: the cluster is resolved before either is checked.
    The positive control is the catalog lookup for both add-ons, which needs no cluster and must succeed.
    """
    eks = ctx.client("eks")
    for name in (_CERT_MANAGER, _OPERATOR):
        assert eks.describe_addon_versions(addonName=name)["addons"], f"positive control: {name} must be catalogued"

    ghost = ctx.unique_name("sim2real-mbes-ghost-")
    not_found = ("ResourceNotFoundException", 404, f"No cluster found for name: {ghost}.")
    calls = {
        "valid-addon": lambda: eks.create_addon(clusterName=ghost, addonName=_CERT_MANAGER),
        "unknown-addon-version": lambda: eks.create_addon(
            clusterName=ghost, addonName=_CERT_MANAGER, addonVersion="v0.0.0-eksbuild.0"),
        "bad-resolve-conflicts": lambda: eks.create_addon(
            clusterName=ghost, addonName=_OPERATOR, resolveConflicts="BANANA"),
    }
    got = {op: _result(fn) for op, fn in calls.items()}
    want = {op: not_found for op in calls}
    assert got == want, (
        f"CreateAddon on a missing cluster must be {not_found!r} regardless of the addonVersion or "
        f"resolveConflicts value; got {got!r}"
    )


def _result(fn) -> tuple:
    """(code, status, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError("the call succeeded; real AWS rejects CreateAddon on a missing cluster")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
