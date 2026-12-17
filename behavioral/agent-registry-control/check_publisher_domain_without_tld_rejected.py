"""publisher-domain-without-tld-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publisher-domain-without-tld-rejected"
GROUP = "publishers"
SERVICES = ["agent-registry-control"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _domains(arc) -> set:
    """Every domain ListPublishers names, across all pages."""
    seen, token = set(), None
    for _ in range(50):
        kw = {"maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = arc.list_publishers(**kw)
        seen |= {p["value"].get("domain") for p in page["items"]}
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError("ListPublishers kept returning a nextToken after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A publisher domain must end in a top-level label: a bare host name is a ValidationException
    and creates nothing, while the same label under example.com is accepted.
    """
    arc = ctx.client("agent-registry-control")
    label = ctx.unique_name("sim2real-behav-tld-").lower()
    domain = f"{label}.example.com"

    accepted = arc.create_publisher(value={"domain": domain}, tags={"sim2real": CHECK})
    arn = accepted["publisherArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: arc.delete_publisher(publisherArn=a),
                             "ResourceNotFoundException"))
    assert accepted["status"] == "ACTION_REQUIRED", f"accepted publisher status {accepted['status']!r}"
    assert accepted["value"] == {"domain": domain}, f"accepted publisher value {accepted['value']!r}"

    refused = _refusal(lambda: arc.create_publisher(value={"domain": label},
                                                    tags={"sim2real": CHECK}))
    pattern = r"(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}"
    expected = ("1 validation error detected: Value at 'value.domain' failed to satisfy constraint: "
                f"Member must satisfy regular expression pattern: {pattern}")
    assert refused == ("ValidationException", expected), (
        f"a domain with no top-level label gave {refused!r}"
    )
    listed = _domains(arc)
    assert domain in listed, "the accepted publisher is missing from ListPublishers"
    assert label not in listed, "the refused bare host name was created as a publisher"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
