"""list-apis-item-agrees-with-get-api."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-apis-item-agrees-with-get-api"
GROUP = "event-api"
SERVICES = ["appsync"]

# Members every API created as below carries, so each must be present in both reads.
_SHARED = ("apiArn", "apiId", "created", "name", "ownerContact", "tags")


def _drop_api(appsync, api_id: str):
    def undo() -> None:
        try:
            appsync.delete_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _listed(appsync, api_id: str):
    # ListApis returns every API in the Region, so the created API's page and neighbours vary
    # from run to run; only a scan of all pages for its id finds the item to compare.
    for page in appsync.get_paginator("list_apis").paginate():
        for item in page["apis"]:
            if item["apiId"] == api_id:
                return item
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one Event API, its ListApis entry carries the same identity, owner contact and tags that
    GetApi returns, while the endpoints and event config are served by GetApi alone.
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-listget-")[:50]
    contact = "platform team"
    labels = {"sim2real": CHECK, "tier": "events"}
    config = {
        "authProviders": [{"authType": "API_KEY"}, {"authType": "AWS_IAM"}],
        "connectionAuthModes": [{"authType": "API_KEY"}],
        "defaultPublishAuthModes": [{"authType": "AWS_IAM"}],
        "defaultSubscribeAuthModes": [{"authType": "API_KEY"}],
    }
    created = appsync.create_api(
        name=name, ownerContact=contact, eventConfig=config, tags=labels
    )["api"]
    api_id = created["apiId"]
    ctx.on_cleanup(_drop_api(appsync, api_id))

    got = appsync.get_api(apiId=api_id)["api"]
    assert got["name"] == name, f"GetApi name {got['name']!r}, expected {name!r}"
    assert got["ownerContact"] == contact, f"GetApi ownerContact {got.get('ownerContact')!r}"
    assert got["tags"] == labels, f"GetApi tags {got.get('tags')!r}, expected {labels!r}"
    assert set(got["dns"]) == {"HTTP", "REALTIME"}, f"GetApi dns keys {sorted(got['dns'])!r}"
    assert got["apiArn"] == f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}", (
        f"GetApi apiArn has an unexpected form: {got['apiArn'].split(':')[:3]!r}"
    )

    item = _listed(appsync, api_id)
    assert item is not None, "the created Event API is absent from every ListApis page"

    missing = {
        side: [f for f in _SHARED if f not in body]
        for side, body in (("list", item), ("get", got))
        if any(f not in body for f in _SHARED)
    }
    assert missing == {}, f"members absent from a read, by read: {missing!r}"
    differ = {f: (item[f], got[f]) for f in _SHARED if item[f] != got[f]}
    assert differ == {}, f"ListApis item and GetApi disagree on (list, get): {differ!r}"
    assert {"dns", "eventConfig"} <= set(got), f"GetApi keys {sorted(got)!r}"
    served = sorted({"dns", "eventConfig"} & set(item))
    assert served == [], f"the ListApis item carries {served!r}, which only GetApi serves"
    assert set(item) <= set(got), f"ListApis item carries keys GetApi lacks: {sorted(item)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
