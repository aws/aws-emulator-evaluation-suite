"""batch-check-layer-availability-splits-unknown-malformed-and-empty-digests."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-check-layer-availability-splits-unknown-malformed-and-empty-digests"
GROUP = "layer-availability"
SERVICES = ["ecr-public"]


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_repository(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One availability probe of an empty repository lists a well-formed unknown digest as an
    UNAVAILABLE layer, while a malformed digest and an empty one come back as separate failures
    with their own codes; a repeat probe still finds no layer, and after deletion it is refused.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-layerprobe-")
    ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _remove_repository(ecr, n))

    unknown = "sha256:" + hashlib.sha256(f"layer bytes never uploaded to {name}".encode()).hexdigest()
    malformed = "sha256:" + "z" * 12
    answer = ecr.batch_check_layer_availability(
        repositoryName=name, layerDigests=[unknown, malformed, ""])

    layers = answer["layers"]
    assert layers == [{"layerDigest": unknown, "layerAvailability": "UNAVAILABLE"}], (
        f"the well-formed unknown digest should list as one UNAVAILABLE layer, got {layers!r}"
    )
    failures = {f["layerDigest"]: (f["failureCode"], f["failureReason"]) for f in answer["failures"]}
    assert sorted(failures) == sorted([malformed, ""]), (
        f"failures named {sorted(failures)!r}, expected the malformed and the empty digest only"
    )
    assert failures[malformed] == (
        "InvalidLayerDigest",
        "Invalid request parameters: layer digest does not match expected regex.",
    ), f"the malformed digest was reported as {failures[malformed]!r}"
    assert failures[""] == (
        "MissingLayerDigest",
        "Invalid request parameters: layer digest cannot be null.",
    ), f"the empty digest was reported as {failures['']!r}"

    again = ecr.batch_check_layer_availability(repositoryName=name, layerDigests=[unknown])
    assert again["layers"] == [{"layerDigest": unknown, "layerAvailability": "UNAVAILABLE"}], (
        f"a repeated probe of the unknown digest listed {again['layers']!r}"
    )
    assert again["failures"] == [], f"a repeated probe reported failures {again['failures']!r}"

    ecr.delete_repository(repositoryName=name)
    gone = _refused(lambda: ecr.batch_check_layer_availability(
        repositoryName=name, layerDigests=[unknown]))
    expected = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    assert gone == expected, f"after DeleteRepository the availability probe answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
