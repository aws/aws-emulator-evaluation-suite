"""search-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["sagemaker"]

_MARK = "sim2real-forged-token"
_VISIBLE_WITHIN_S = 180.0
_FORGED = "c2ltMnJlYWwtdG9rZW4tbmV2ZXItaXNzdWVk"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Search continues from a NextToken it issued but refuses one it never issued, so a caller
    cannot resume a listing from a fabricated position.
    """
    sm = ctx.client("sagemaker")
    run_id = ctx.unique_name("ft-")
    names = [f"{run_id}-a", f"{run_id}-b"]
    for name in names:
        sm.create_experiment(
            ExperimentName=name,
            Tags=[{"Key": _MARK, "Value": run_id}, {"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: sm.delete_experiment(ExperimentName=n), "ResourceNotFound")
        )

    def search(size: int, token: str | None = None) -> dict:
        kwargs = {
            "Resource": "Experiment",
            "SearchExpression": {
                "Filters": [{"Name": f"Tags.{_MARK}", "Operator": "Equals", "Value": run_id}]
            },
            "SortBy": "ExperimentName",
            "SortOrder": "Ascending",
            "MaxResults": size,
        }
        if token is not None:
            kwargs["NextToken"] = token
        return sm.search(**kwargs)

    # The search index catches up with new experiments after a delay; wait for both.
    deadline = time.monotonic() + _VISIBLE_WITHIN_S
    while True:
        seen = sorted(r["Experiment"]["ExperimentName"] for r in search(100)["Results"])
        if seen == names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"Search listed {seen!r} after {_VISIBLE_WITHIN_S}s, not {names!r}")
        time.sleep(2)

    # Positive control: the token Search issued resumes after the first page.
    first = search(1)
    issued = first.get("NextToken")
    assert issued, f"two matches at MaxResults=1 must yield a NextToken; got {first!r}"
    second = search(1, issued)
    got = [r["Experiment"]["ExperimentName"] for r in second["Results"]]
    assert got == [names[1]], f"the issued token resumed at {got!r}, expected [{names[1]!r}]"

    refused = _refusal(lambda: search(1, _FORGED))
    assert refused == ("ValidationException", "Invalid or Expired NextToken"), (
        f"a NextToken Search never issued must be refused; got {refused!r}"
    )

    # The refusal leaves the listing intact: the issued token still works afterwards.
    again = search(1, issued)
    got = [r["Experiment"]["ExperimentName"] for r in again["Results"]]
    assert got == [names[1]], f"after the refusal the issued token resumed at {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
