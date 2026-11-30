"""cp-domain-tags-at-create-round-trip-through-get-domain-and-list-tags."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-domain-tags-at-create-round-trip-through-get-domain-and-list-tags"
GROUP = "domain-config"
SERVICES = ["customer-profiles"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags passed to CreateDomain come back from CreateDomain, GetDomain and ListTagsForResource
    alike, and after DeleteDomain, ListTagsForResource on the same ARN reports its own not-found
    — a different exception than GetDomain's, since the tagging surface is a separate store.
    """
    cp = ctx.client("customer-profiles")
    want = {"sim2real": "behav-cp", "env": "test"}
    name = ctx.unique_name("sim2real-behav-cp-")
    created = cp.create_domain(DomainName=name, DefaultExpirationDays=366, Tags=want)
    ctx.on_cleanup(lambda: _ignore_not_found(lambda: cp.delete_domain(DomainName=name)))

    assert created["Tags"] == want, (
        f"CreateDomain echoed Tags {created.get('Tags')!r}, expected {want!r}"
    )
    got = cp.get_domain(DomainName=name)
    assert got["Tags"] == want, f"GetDomain reports Tags {got.get('Tags')!r}, expected {want!r}"

    arn = f"arn:aws:profile:{ctx.region}:{ctx.account}:domains/{name}"
    listed = cp.list_tags_for_resource(resourceArn=arn)["tags"]
    assert listed == want, (
        f"ListTagsForResource on {arn!r} reports {listed!r}, expected {want!r}"
    )

    cp.delete_domain(DomainName=name)
    code, message = _error(lambda: cp.list_tags_for_resource(resourceArn=arn))
    assert (code, message) == ("NotFoundException", "Resource was not found"), (
        f"ListTagsForResource on the deleted domain's ARN reported {(code, message)!r}, "
        f"expected {('NotFoundException', 'Resource was not found')!r} — the tagging surface's "
        f"own not-found, distinct from GetDomain's ResourceNotFoundException"
    )


def _error(fn):
    """Call fn(); return its (code, message). An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but the call SUCCEEDED and returned {result!r}")


def _ignore_not_found(fn):
    try:
        fn()
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
