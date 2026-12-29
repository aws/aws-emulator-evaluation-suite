"""create-repository-name-with-an-empty-path-component-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-name-with-an-empty-path-component-rejected"
GROUP = "naming"
SERVICES = ["ecr"]

_PATTERN_REFUSAL = (
    "Invalid parameter at 'repositoryName' failed to satisfy constraint: 'must satisfy "
    "regular expression '[a-z0-9]+((\\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\\.|_|__|-+)"
    "[a-z0-9]+)*)*''"
)


def _refused_create(ctx, ecr, name, tagged):
    """(code, message) of a refused CreateRepository; an accepted one is removed, then fails."""
    try:
        answer = ecr.create_repository(repositoryName=name, tags=tagged)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda: _drop_repository(ecr, name))
    raise AssertionError(f"CreateRepository({name!r}) was expected to be refused: {answer!r}")


def _drop_repository(ecr, name):
    """Force-delete one repository; only RepositoryNotFoundException counts as already gone."""
    try:
        ecr.delete_repository(repositoryName=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _own_names(ecr, prefix):
    """Every repository name in the registry that starts with ``prefix``, across all pages."""
    names = set()
    for page in ecr.get_paginator("describe_repositories").paginate():
        names.update(r["repositoryName"] for r in page["repositories"]
                     if r["repositoryName"].startswith(prefix))
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRepository refuses a name with a double slash and one ending in a slash with the
    pattern message and creates neither; the single-slash namespace neighbour is created.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-create.html
    """
    ecr = ctx.client("ecr")
    base = ctx.unique_name("sim2real-ecr-slash-").lower()
    good = f"{base}/app"
    tagged = [{"Key": "sim2real", "Value": CHECK}]

    ecr.create_repository(repositoryName=good, tags=tagged)
    ctx.on_cleanup(lambda: _drop_repository(ecr, good))

    for bad in (f"{base}//app", f"{base}/"):
        got = _refused_create(ctx, ecr, bad, tagged)
        assert got == ("InvalidParameterException", _PATTERN_REFUSAL), (
            f"CreateRepository({bad!r}) answered {got!r}"
        )

    # The namespace neighbour is listed once the registry's listing has caught up.
    deadline = time.monotonic() + 60
    present = _own_names(ecr, base)
    while present != {good} and time.monotonic() < deadline:
        time.sleep(2)
        present = _own_names(ecr, base)
    assert present == {good}, (
        f"repositories under {base!r} are {sorted(present)!r}, expected only {good!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
