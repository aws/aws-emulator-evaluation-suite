"""list-databases-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-databases-unissued-next-token-rejected"
GROUP = "data-plane"
SERVICES = ["redshift-data"]

_FORGED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"
_REFUSAL = ("ValidationException", "Invalid pagination token provided.")


def _poll(read, done, *, budget_s, what):
    """Read until ``done(value)``, waiting 2 s then doubling to 15 s; raise once ``budget_s`` is spent."""
    deadline, pause = time.monotonic() + budget_s, 2
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s}s, last {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15)


def _state(read, key):
    try:
        return read()[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _serverless_target(ctx):
    rss = ctx.client("redshift-serverless")
    names = {"ns": ctx.unique_name("sim2real-tok-ns-"), "wg": ctx.unique_name("sim2real-tok-wg-")}
    label = [{"key": "sim2real", "value": CHECK}]

    rss.create_namespace(namespaceName=names["ns"], dbName="dev", tags=label)

    def remove_namespace(ns=names["ns"]):
        # A namespace whose workgroup was just deleted can answer ConflictException for a while.
        for attempt in range(10):
            try:
                rss.delete_namespace(namespaceName=ns)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    break
                if code != "ConflictException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 30))
        _poll(lambda: _state(lambda: rss.get_namespace(namespaceName=ns), "namespace"),
              lambda s: s is None, budget_s=420, what=f"namespace {ns} removed")

    ctx.on_cleanup(remove_namespace)
    _poll(lambda: _state(lambda: rss.get_namespace(namespaceName=names["ns"]), "namespace"),
          lambda s: s == "AVAILABLE", budget_s=300, what="namespace available")

    rss.create_workgroup(workgroupName=names["wg"], namespaceName=names["ns"], baseCapacity=8,
                         publiclyAccessible=False, subnetIds=ctx.network().subnet_ids, tags=label)

    def remove_workgroup(wg=names["wg"]):
        try:
            rss.delete_workgroup(workgroupName=wg)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        # The namespace delete is refused while its workgroup still exists.
        _poll(lambda: _state(lambda: rss.get_workgroup(workgroupName=wg), "workgroup"),
              lambda s: s is None, budget_s=420, what=f"workgroup {wg} removed")

    ctx.on_cleanup(remove_workgroup)
    _poll(lambda: _state(lambda: rss.get_workgroup(workgroupName=names["wg"]), "workgroup"),
          lambda s: s == "AVAILABLE", budget_s=1200, what="workgroup available")
    return {"WorkgroupName": names["wg"], "Database": "dev"}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListDatabases refuses a NextToken it never issued with ValidationException, while the token
    it did issue resumes the same listing and the walk still names every database once."""
    rd = ctx.client("redshift-data")
    target = _serverless_target(ctx)

    first = rd.list_databases(MaxResults=1, **target)
    issued = first.get("NextToken")
    assert len(first["Databases"]) == 1, f"MaxResults=1 returned {first['Databases']!r}"
    assert issued, f"a one-name first page carried no NextToken: {first!r}"

    got = _refusal(lambda: rd.list_databases(MaxResults=1, NextToken=_FORGED, **target))
    assert got == _REFUSAL, f"an unissued NextToken was answered {got!r}, expected {_REFUSAL!r}"

    # The legal neighbour: the token the service issued resumes the walk past the first page.
    resumed = rd.list_databases(MaxResults=1, NextToken=issued, **target)
    assert len(resumed["Databases"]) <= 1, f"the resumed page held {resumed['Databases']!r}"
    assert not set(resumed["Databases"]) & set(first["Databases"]), (
        f"the resumed page {resumed['Databases']!r} repeats the first page {first['Databases']!r}"
    )

    walked, page = list(first["Databases"]), resumed
    for _ in range(40):
        walked += page["Databases"]
        token = page.get("NextToken")
        if not token:
            break
        page = rd.list_databases(MaxResults=1, NextToken=token, **target)
    else:
        raise AssertionError(f"the MaxResults=1 walk was still paging after 40 pages: {walked!r}")

    whole, token = [], None
    for _ in range(40):
        page = rd.list_databases(**target, **({"NextToken": token} if token else {}))
        whole += page["Databases"]
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(f"the unpaged listing was still paging after 40 pages: {whole!r}")

    assert "dev" in whole, f"the namespace's own database is missing from {whole!r}"
    assert len(walked) == len(set(walked)), f"the issued-token walk repeats a name: {walked!r}"
    assert sorted(walked) == sorted(whole), (
        f"the issued-token walk {sorted(walked)!r} differs from the unpaged listing {sorted(whole)!r}"
    )

    again = _refusal(lambda: rd.list_databases(NextToken=_FORGED, **target))
    assert again == _REFUSAL, f"without MaxResults the unissued token was answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
