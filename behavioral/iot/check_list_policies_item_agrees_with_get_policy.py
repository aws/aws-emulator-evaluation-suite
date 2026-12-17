"""list-policies-item-agrees-with-get-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-policies-item-agrees-with-get-policy"
GROUP = "relation"
SERVICES = ["iot"]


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
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(iot) -> dict[str, dict]:
    """Every ListPolicies item, keyed by policy name, across all pages."""
    found: dict[str, dict] = {}
    marker = None
    for _ in range(200):
        req = {"pageSize": 50}
        if marker:
            req["marker"] = marker
        page = iot.list_policies(**req)
        for item in page["policies"]:
            found[item["policyName"]] = item
        marker = page.get("nextMarker")
        if not marker:
            return found
    raise AssertionError("ListPolicies kept returning a nextMarker after 200 pages")


def _listed_when(iot, present: list[str], absent: list[str]) -> dict[str, dict]:
    """ListPolicies once it shows every name in ``present`` and none in ``absent``."""
    deadline = time.monotonic() + 60
    while True:
        found = _listed(iot)
        if all(n in found for n in present) and not any(n in found for n in absent):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListPolicies never converged: want {present!r} listed and {absent!r} not; "
                f"listed of those: {sorted(n for n in present + absent if n in found)!r}"
            )
        time.sleep(2)


def _document(topic: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iot:Publish", "Resource": topic}],
    })


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListPolicies item carries the same policyName and policyArn that GetPolicy returns for it,
    the ARN names the caller's account, Region and policy; a deleted policy leaves both views.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-polrel-")
    names = [f"{stem}-a", f"{stem}-b"]
    topic_base = f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{stem}"

    for i, name in enumerate(names):
        iot.create_policy(
            policyName=name,
            policyDocument=_document(f"{topic_base}/{i}"),
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_policy(policyName=n),
                                 "ResourceNotFoundException"))

    listed = _listed_when(iot, names, [])
    for name in names:
        got = iot.get_policy(policyName=name)
        item = listed[name]
        assert item["policyName"] == got["policyName"] == name, (
            f"names disagree: list {item['policyName']!r}, get {got['policyName']!r}, created {name!r}"
        )
        assert item["policyArn"] == got["policyArn"], (
            f"ARNs disagree for {name!r}: list {item['policyArn']!r}, get {got['policyArn']!r}"
        )
        want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:policy/{name}"
        assert got["policyArn"] == want_arn, (
            f"policyArn for {name!r} has the wrong form: {got['policyArn']!r}"
        )
    assert listed[names[0]]["policyArn"] != listed[names[1]]["policyArn"], (
        f"two policies listed with one ARN: {listed[names[0]]['policyArn']!r}"
    )

    gone = names[0]
    iot.delete_policy(policyName=gone)
    code, msg = _refusal(lambda: iot.get_policy(policyName=gone))
    assert (code, msg) == ("ResourceNotFoundException", "Policy default version not found"), (
        f"GetPolicy on the deleted policy gave {(code, msg)!r}"
    )
    after = _listed_when(iot, [names[1]], [gone])
    kept = names[1]
    assert after[kept]["policyArn"] == iot.get_policy(policyName=kept)["policyArn"], (
        f"the remaining policy's list item no longer matches GetPolicy: {after[kept]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
