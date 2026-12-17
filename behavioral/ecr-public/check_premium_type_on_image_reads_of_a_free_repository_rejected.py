"""premium-type-on-image-reads-of-a-free-repository-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "premium-type-on-image-reads-of-a-free-repository-rejected"
GROUP = "repository-types"
SERVICES = ["ecr-public"]


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused but answered {answer!r}")


def _remove(ecr, name):
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The repositoryType member selects the repository namespace: image reads that name a free
    repository with type PREMIUM are refused, while type FREE and the default reach it.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-typeread-")
    made = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _remove(ecr, n))
    assert made["repository"]["repositoryName"] == name, f"CreateRepository answered {made['repository']!r}"
    digest = "sha256:" + hashlib.sha256(f"absent layer {name}".encode()).hexdigest()

    def reads(kind):
        typed = {} if kind is None else {"repositoryType": kind}
        return {
            "DescribeImages": lambda: ecr.describe_images(repositoryName=name, **typed),
            "DescribeImageTags": lambda: ecr.describe_image_tags(repositoryName=name, **typed),
            "BatchCheckLayerAvailability": lambda: ecr.batch_check_layer_availability(
                repositoryName=name, layerDigests=[digest], **typed),
        }

    for kind in (None, "FREE"):
        got = {op: call() for op, call in reads(kind).items()}
        assert got["DescribeImages"]["imageDetails"] == [], f"type {kind!r}: DescribeImages {got['DescribeImages']!r}"
        assert got["DescribeImageTags"]["imageTagDetails"] == [], (
            f"type {kind!r}: DescribeImageTags {got['DescribeImageTags']!r}"
        )
        checked = got["BatchCheckLayerAvailability"]
        layers = [(x["layerDigest"], x["layerAvailability"]) for x in checked["layers"]]
        assert layers == [(digest, "UNAVAILABLE")] and checked["failures"] == [], (
            f"type {kind!r}: BatchCheckLayerAvailability layers={checked['layers']!r} failures={checked['failures']!r}"
        )

    not_found = (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    )
    for op, call in reads("PREMIUM").items():
        got = _refused(call)
        assert got == not_found, f"{op} with type PREMIUM on a free repository answered {got!r}"

    listed = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in listed] == [name], f"the free repository should survive, got {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
