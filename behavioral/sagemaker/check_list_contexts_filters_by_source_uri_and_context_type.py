"""list-contexts-filters-by-source-uri-and-context-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contexts-filters-by-source-uri-and-context-type"
GROUP = "listing"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:context/(.+)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _contexts(sm, **filters) -> list[dict]:
    """Every ContextSummary ListContexts returns for ``filters``, following NextToken."""
    found: list[dict] = []
    kwargs = dict(filters, MaxResults=1)
    for _ in range(20):
        page = sm.list_contexts(**kwargs)
        found.extend(page["ContextSummaries"])
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token
    raise AssertionError(f"ListContexts kept paging after 20 pages; {len(found)} entries so far")


def _poll_names(ctx, sm, want: set[str], **filters) -> list[dict]:
    """Poll ListContexts under ``filters`` until the names it returns are exactly ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while True:
        rows = _contexts(sm, **filters)
        names = {r["ContextName"] for r in rows}
        if names == want:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"ListContexts {sorted(filters)} returned {sorted(names)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListContexts returns only the contexts whose SourceUri, or whose ContextType, equals the
    filter, each summary echoing its ARN, name, type and source, and drops a context once deleted.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListContexts.html
    """
    sm = ctx.client("sagemaker")
    base = ctx.unique_name("sim2real-lsctx-")
    shared_type = f"Stage-{base}"
    specs = {
        f"{base}-a": (f"https://example.com/pipelines/{base}/a", shared_type),
        f"{base}-b": (f"https://example.com/pipelines/{base}/b", shared_type),
        f"{base}-c": (f"https://example.com/pipelines/{base}/c", f"Other-{base}"),
    }
    arns: dict[str, str] = {}
    for name, (uri, ctype) in specs.items():
        resp = sm.create_context(
            ContextName=name,
            Source={"SourceUri": uri, "SourceType": "Custom"},
            ContextType=ctype,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: sm.delete_context(ContextName=n), "ResourceNotFound"))
        arn = resp["ContextArn"]
        m = _ARN.match(arn)
        assert m and m.group(1) == name, f"CreateContext returned ARN of shape {arn!r} for {name!r}"
        arns[name] = arn

    by_uri = _poll_names(ctx, sm, {f"{base}-b"}, SourceUri=specs[f"{base}-b"][0])
    row = by_uri[0]
    assert row["ContextArn"] == arns[f"{base}-b"], "the SourceUri match lists a different ARN"
    assert row["ContextType"] == shared_type, f"listed ContextType was {row['ContextType']!r}"
    assert row["Source"]["SourceUri"] == specs[f"{base}-b"][0], f"listed Source was {row['Source']!r}"
    assert row["Source"].get("SourceType") == "Custom", f"listed Source was {row['Source']!r}"

    by_type = _poll_names(ctx, sm, {f"{base}-a", f"{base}-b"}, ContextType=shared_type)
    assert {r["ContextArn"] for r in by_type} == {arns[f"{base}-a"], arns[f"{base}-b"]}, (
        "the ContextType match lists ARNs other than the two created with that type"
    )

    sm.delete_context(ContextName=f"{base}-a")
    _poll_names(ctx, sm, {f"{base}-b"}, ContextType=shared_type)
    _poll_names(ctx, sm, set(), SourceUri=specs[f"{base}-a"][0])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
