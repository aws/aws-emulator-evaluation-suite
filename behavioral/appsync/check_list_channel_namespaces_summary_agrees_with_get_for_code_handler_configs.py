"""list-channel-namespaces-summary-agrees-with-get-for-code-handler-configs."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-namespaces-summary-agrees-with-get-for-code-handler-configs"
GROUP = "event-api"
SERVICES = ["appsync"]

_KEY_ONLY = [{"authType": "API_KEY"}]

_HANDLERS = """export const onPublish = {
  request(ctx) {
    const kept = ctx.events.filter((ev) => ev.payload.level !== "debug");
    return { method: "POST", resourcePath: "/event", params: { body: { events: kept } } };
  },
  response(ctx) {
    return ctx.events;
  },
};
export const onSubscribe = {
  request(ctx) {
    return { method: "GET", resourcePath: "/event" };
  },
  response(ctx) {
    return null;
  },
};
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summaries(appsync, api_id: str) -> dict:
    """Every ListChannelNamespaces entry over one-item pages, keyed by name."""
    found, token = {}, None
    while True:
        kwargs = {"apiId": api_id, "maxResults": 1, **({"nextToken": token} if token else {})}
        page = appsync.list_channel_namespaces(**kwargs)
        for ns in page["channelNamespaces"]:
            found[ns["name"]] = ns
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetChannelNamespace returns the CODE handlerConfigs and handler code a namespace was created
    with; the ListChannelNamespaces summary omits both and equals the get on every member it has.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-nshandlers-"),
        eventConfig={
            "authProviders": _KEY_ONLY,
            "connectionAuthModes": _KEY_ONLY,
            "defaultPublishAuthModes": _KEY_ONLY,
            "defaultSubscribeAuthModes": _KEY_ONLY,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    appsync.create_data_source(
        apiId=api_id, name="selfRelay", type="HTTP",
        httpConfig={"endpoint": f"https://{api['dns']['HTTP']}"},
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="selfRelay"), "NotFoundException",
    ))
    bound = {"behavior": "CODE", "integration": {"dataSourceName": "selfRelay"}}
    handler_configs = {"onPublish": bound, "onSubscribe": bound}
    sent = {
        "audit": {
            "codeHandlers": _HANDLERS,
            "handlerConfigs": handler_configs,
            "tags": {"sim2real": CHECK, "stream": "audit"},
        },
        "plain": {"tags": {"sim2real": CHECK}},
    }
    for name, spec in sent.items():
        appsync.create_channel_namespace(apiId=api_id, name=name, **spec)
        ctx.on_cleanup(_teardown(
            lambda n=name: appsync.delete_channel_namespace(apiId=api_id, name=n),
            "NotFoundException",
        ))

    full = {n: appsync.get_channel_namespace(apiId=api_id, name=n)["channelNamespace"] for n in sent}
    audit = full["audit"]
    assert audit.get("handlerConfigs") == handler_configs, (
        f"GetChannelNamespace returned handlerConfigs {audit.get('handlerConfigs')!r}, "
        f"expected {handler_configs!r}"
    )
    assert audit.get("codeHandlers") == _HANDLERS, "GetChannelNamespace changed the handler code"
    for name, spec in sent.items():
        assert full[name].get("tags") == spec["tags"], (
            f"{name}: tags read back as {full[name].get('tags')!r}, expected {spec['tags']!r}"
        )
    assert "codeHandlers" not in full["plain"], (
        "a namespace created without handlers reads back with codeHandlers"
    )

    listed = {}
    for attempt in range(8):
        listed = _summaries(appsync, api_id)
        if set(sent) <= set(listed):
            break
        time.sleep(min(2 ** attempt, 10))
    assert sorted(listed) == sorted(sent), (
        f"ListChannelNamespaces named {sorted(listed)!r}, expected exactly {sorted(sent)!r}"
    )
    for name, got in full.items():
        item = listed[name]
        extra = sorted(set(item) - set(got))
        assert extra == [], f"{name}: the list entry carries members the get lacks: {extra!r}"
        differing = sorted(k for k in item if item[k] != got[k])
        assert differing == [], (
            f"{name}: list and get disagree on {differing!r}: "
            f"list={ {k: item[k] for k in differing}!r} get={ {k: got[k] for k in differing}!r}"
        )
        shared = {"apiId", "name", "channelNamespaceArn", "created", "lastModified", "tags"}
        assert shared <= set(item), (
            f"{name}: the list entry lacks {sorted(shared - set(item))!r} that the get returns"
        )
    for member in ("codeHandlers", "handlerConfigs"):
        assert member not in listed["audit"], (
            f"the ListChannelNamespaces summary includes {member}, which only the get returns"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
