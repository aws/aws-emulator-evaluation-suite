"""list-environments-rejects-unissued-next-token."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-environments-rejects-unissued-next-token"
GROUP = "pagination"
SERVICES = ["appconfig"]

_TAG = {"sim2real": "list-environments-unissued-token"}
_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"


def _gone_ok(undo):
    """Cleanup that treats only ResourceNotFoundException as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the forged token was accepted; the page returned was {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListEnvironments refuses a NextToken it never issued, while the tokens it does issue
    walk one-item pages whose union is exactly the unpaged environment set, each once.
    """
    ac = ctx.client("appconfig")

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-envpg-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_application(ApplicationId=app_id)))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id has an unexpected form: {app_id!r}"

    made = set()
    for label in ("alpha", "beta", "gamma"):
        env_id = ac.create_environment(
            ApplicationId=app_id, Name=ctx.unique_name(f"sim2real-{label}-"), Tags=_TAG
        )["Id"]
        ctx.on_cleanup(
            _gone_ok(lambda e=env_id: ac.delete_environment(ApplicationId=app_id, EnvironmentId=e))
        )
        assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), f"environment id has an unexpected form: {env_id!r}"
        made.add(env_id)
    assert len(made) == 3, f"three creates returned {len(made)} distinct environment ids: {sorted(made)!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        whole = ac.list_environments(ApplicationId=app_id, MaxResults=50)
        unpaged = [e["Id"] for e in whole["Items"]]
        if set(unpaged) >= made or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert "NextToken" not in whole, f"a 50-item page of 3 environments still carried a NextToken: {whole!r}"
    assert sorted(unpaged) == sorted(made), f"unpaged list {sorted(unpaged)!r} != created {sorted(made)!r}"

    paged: list[str] = []
    issued: list[str] = []
    token = None
    for _ in range(10):
        kwargs = {"ApplicationId": app_id, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = ac.list_environments(**kwargs)
        assert len(page["Items"]) <= 1, f"MaxResults=1 returned {len(page['Items'])} items"
        paged.extend(e["Id"] for e in page["Items"])
        token = page.get("NextToken")
        if not token:
            break
        issued.append(token)
    else:
        raise AssertionError(f"one-item paging did not end within 10 pages; collected {paged!r}")

    assert issued, "a one-item page over three environments issued no NextToken"
    assert len(paged) == len(set(paged)), f"paging returned an environment twice: {paged!r}"
    assert sorted(paged) == sorted(unpaged), (
        f"paged ids {sorted(paged)!r} differ from the unpaged list {sorted(unpaged)!r}"
    )
    assert _FORGED_TOKEN not in issued, "the forged token was among the tokens AWS issued"

    code, message = _refusal(
        lambda: ac.list_environments(ApplicationId=app_id, MaxResults=1, NextToken=_FORGED_TOKEN)
    )
    assert (code, message) == ("BadRequestException", f"Invalid nextToken parameter {_FORGED_TOKEN}."), (
        f"an unissued NextToken gave {(code, message)!r}"
    )

    again = ac.list_environments(ApplicationId=app_id, MaxResults=1, NextToken=issued[0])
    assert len(again["Items"]) == 1 and again["Items"][0]["Id"] in made, (
        f"an issued token stopped working after the refusal: {again['Items']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
