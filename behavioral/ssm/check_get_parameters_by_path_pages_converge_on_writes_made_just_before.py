"""get-parameters-by-path-pages-converge-on-writes-made-just-before."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameters-by-path-pages-converge-on-writes-made-just-before"
GROUP = "pagination"
SERVICES = ["ssm"]


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner still allows this check."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(ssm, path: str) -> tuple[list[tuple[str, str, int]], list[int]]:
    """(name, value, version) of every entry under ``path`` one page of one at a time."""
    seen: list[tuple[str, str, int]] = []
    sizes: list[int] = []
    token = None
    for _ in range(25):
        kwargs = {"Path": path, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = ssm.get_parameters_by_path(**kwargs)
        batch = page["Parameters"]
        seen.extend((p["Name"], p["Value"], p["Version"]) for p in batch)
        sizes.append(len(batch))
        token = page.get("NextToken")
        if not token:
            return seen, sizes
    raise AssertionError(f"still handed a NextToken after 25 pages; entries so far {seen!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After a create, an overwrite and a delete under one path, paging GetParametersByPath one
    entry at a time converges on exactly the live parameters, each once at its latest version.
    """
    ssm = ctx.client("ssm")
    path = "/" + ctx.unique_name("sim2real-pgpath-")
    names = {k: f"{path}/{k}" for k in ("alpha", "bravo", "charlie", "delta")}

    for key in ("alpha", "bravo", "charlie"):
        ssm.put_parameter(Name=names[key], Value=f"{key}-one", Type="String",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(lambda n=names[key]: ssm.delete_parameter(Name=n),
                                 "ParameterNotFound"))

    rewritten = ssm.put_parameter(Name=names["bravo"], Value="bravo-two", Type="String",
                                  Overwrite=True)
    assert rewritten["Version"] == 2, f"overwriting bravo minted version {rewritten['Version']!r}"
    ssm.delete_parameter(Name=names["charlie"])
    ssm.put_parameter(Name=names["delta"], Value="delta-one", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=names["delta"]),
                             "ParameterNotFound"))

    want = sorted([(names["alpha"], "alpha-one", 1), (names["bravo"], "bravo-two", 2),
                   (names["delta"], "delta-one", 1)])
    budget = _budget_s(ctx, 60.0)
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        seen, sizes = _walk(ssm, path)
        if sorted(seen) == want:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"pages never converged in {budget:.0f}s: last {seen!r}, "
                                 f"expected {want!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)

    assert all(n <= 1 for n in sizes), f"MaxResults=1 returned pages of sizes {sizes!r}"
    assert names["charlie"] not in {n for n, _, _ in seen}, "the deleted parameter is still listed"

    direct = ssm.get_parameter(Name=names["bravo"])["Parameter"]
    assert (direct["Value"], direct["Version"]) == ("bravo-two", 2), (
        f"GetParameter read bravo as {(direct['Value'], direct['Version'])!r}"
    )
    try:
        gone = ssm.get_parameter(Name=names["charlie"])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the deleted parameter still reads as {gone!r}")
    # GetParameter's not-found refusal carries no message text.
    assert got == ("ParameterNotFound", ""), f"reading the deleted parameter gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
