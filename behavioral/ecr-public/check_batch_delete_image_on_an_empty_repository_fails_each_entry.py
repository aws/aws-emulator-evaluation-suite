"""batch-delete-image-on-an-empty-repository-fails-each-entry."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-image-on-an-empty-repository-fails-each-entry"
GROUP = "image-deletion"
SERVICES = ["ecr-public"]
_DIGEST_SHAPE = (
    "Invalid request parameters: image digest should satisfy the regex '[a-zA-Z0-9-_+.]+:[a-fA-F0-9]+'"
)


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


def _key(image_id):
    return (image_id.get("imageTag"), image_id.get("imageDigest"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchDeleteImage on an empty repository deletes nothing and answers each entry with its own
    failure: an unknown tag or digest ImageNotFound, a malformed digest InvalidImageDigest; the
    repository stays, empty, and a non-force DeleteRepository then removes it.
    """
    ecr = ctx.client("ecr-public")
    name = ctx.unique_name("sim2real-ecrpub-bdiempty-")
    made = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _remove(ecr, n))
    assert made["repository"]["repositoryName"] == name, f"CreateRepository answered {made['repository']!r}"

    unknown = "sha256:" + hashlib.sha256(f"never pushed {name}".encode()).hexdigest()
    malformed = "sha256:not-a-hex-digest"
    entries = [{"imageTag": "never-pushed"}, {"imageDigest": unknown}, {"imageDigest": malformed}]
    answer = ecr.batch_delete_image(repositoryName=name, imageIds=entries)
    assert answer["imageIds"] == [], f"nothing exists to delete, yet imageIds were {answer['imageIds']!r}"
    failures = {_key(f["imageId"]): (f.get("failureCode"), f.get("failureReason")) for f in answer["failures"]}
    assert failures == {
        ("never-pushed", None): ("ImageNotFound", "Requested image not found"),
        (None, unknown): ("ImageNotFound", "Requested image not found"),
        (None, malformed): ("InvalidImageDigest", _DIGEST_SHAPE),
    }, f"per-entry failures were {failures!r}"

    images = ecr.describe_images(repositoryName=name)["imageDetails"]
    assert images == [], f"the repository should still read empty, DescribeImages gave {images!r}"
    listed = ecr.describe_repositories(repositoryNames=[name])["repositories"]
    assert [r["repositoryName"] for r in listed] == [name], f"the repository should survive, got {listed!r}"

    ecr.delete_repository(repositoryName=name)
    gone = _refused(lambda: ecr.batch_delete_image(repositoryName=name, imageIds=[{"imageTag": "never-pushed"}]))
    assert gone == (
        "RepositoryNotFoundException",
        f"The repository with name '{name}' does not exist in the registry with id '{ctx.account}'",
    ), f"after DeleteRepository, BatchDeleteImage answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
