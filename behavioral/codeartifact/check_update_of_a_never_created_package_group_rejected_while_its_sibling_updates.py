"""update-of-a-never-created-package-group-rejected-while-its-sibling-updates."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-of-a-never-created-package-group-rejected-while-its-sibling-updates'
GROUP = 'package-groups'
SERVICES = ['codeartifact']

_LIVE = "/generic/catalog/*"
_ABSENT = "/generic/catalog-archive/*"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises. An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePackageGroup on a pattern never created in the domain is refused as not found and
    creates nothing, while the identical update of an existing sibling group succeeds.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-pgmissing-")

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))

    ca.create_package_group(domain=domain, packageGroup=_LIVE, description="Catalog packages",
                            tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_package_group(domain=domain, packageGroup=_LIVE),
                             "ResourceNotFoundException"))

    # A wrongly accepted update would have created the group; undo it so it cannot leak.
    ctx.on_cleanup(_teardown(lambda: ca.delete_package_group(domain=domain, packageGroup=_ABSENT),
                             "ResourceNotFoundException"))
    code, msg = _refusal(lambda: ca.update_package_group(
        domain=domain, packageGroup=_ABSENT, description="Archived catalog packages"))
    assert code == "ResourceNotFoundException", f"updating an absent group answered {code!r}"
    # The message names the domain and its owner between these fixed parts; those are masked.
    head = f"Package Group not found not found. Package Group '{_ABSENT}' in domain "
    tail = " does not exist"
    assert msg.startswith(head) and msg.endswith(tail), (
        f"refusal message {msg!r}, expected {head!r}<domain> owned by account <account>{tail!r}"
    )

    code, _ = _refusal(lambda: ca.describe_package_group(domain=domain, packageGroup=_ABSENT))
    assert code == "ResourceNotFoundException", (
        f"after the refused update, describing the absent group answered {code!r}"
    )

    ok = ca.update_package_group(domain=domain, packageGroup=_LIVE,
                                 description="Archived catalog packages")["packageGroup"]
    assert (ok["pattern"], ok["description"]) == (_LIVE, "Archived catalog packages"), (
        f"the sibling's update answered {ok!r}"
    )
    read = ca.describe_package_group(domain=domain, packageGroup=_LIVE)["packageGroup"]
    assert read["description"] == "Archived catalog packages", (
        f"the sibling reads description {read.get('description')!r} after its update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
