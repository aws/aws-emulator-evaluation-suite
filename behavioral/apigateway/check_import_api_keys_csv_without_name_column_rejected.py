"""import-api-keys-csv-without-name-column-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-keys-csv-without-name-column-rejected"
GROUP = "api-keys"
SERVICES = ["apigateway"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _keys_by_value(ag, values):
    """Map each of ``values`` to the ids of the API keys holding it, from one full listing."""
    found = {value: [] for value in values}
    for page in ag.get_paginator("get_api_keys").paginate(includeValues=True):
        for item in page.get("items", []):
            if item.get("value") in found:
                found[item["value"]].append(item["id"])
    return found


def _listed_until(ag, values, wanted, ctx):
    """Poll the key listing until ``wanted`` (value -> ids) holds; return that last listing."""
    deadline = time.monotonic() + min(60.0, ctx.time_left() - 30)
    listed = _keys_by_value(ag, values)
    while any(listed[v] != ids for v, ids in wanted.items()) and time.monotonic() < deadline:
        time.sleep(2)
        listed = _keys_by_value(ag, values)
    return listed


def _drop_key(ag, key_id):
    """A teardown deleting one API key; NotFoundException means it is already gone."""
    def undo():
        try:
            ag.delete_api_key(apiKey=key_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NotFoundException":
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ImportApiKeys refuses a CSV whose header carries Key but no Name column: it creates no key
    and leaves the key already holding that value as it was, while a named import succeeds.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-key-file-format.html
    """
    ag = ctx.client("apigateway")
    key_value = ctx.unique_name("sim2realimportedkeyvalue")
    other_value = ctx.unique_name("sim2realcontrolkeyvalue")
    key_name = ctx.unique_name("sim2real-imported-key-")
    other_name = ctx.unique_name("sim2real-control-key-")
    values = (key_value, other_value)
    for value in values:
        assert 20 <= len(value) <= 128, f"key value length {len(value)} is outside 20..128"

    # Header names are case-insensitive and columns may come in any order.
    named = f"Key,NAME,description\n{key_value},{key_name},imported with a name\n".encode()
    imported = ag.import_api_keys(body=named, format="csv", failOnWarnings=True)
    ids = imported.get("ids", [])
    for key_id in ids:
        ctx.on_cleanup(_drop_key(ag, key_id))
    assert len(ids) == 1, f"importing one row returned {len(ids)} ids"
    assert imported.get("warnings", []) == [], f"the import warned: {imported['warnings']!r}"
    listed = _listed_until(ag, values, {key_value: ids}, ctx)
    assert listed[key_value] == ids, (
        f"the key listing holds {len(listed[key_value])} key(s) with the imported value, expected 1"
    )

    # Re-importing a key value overwrites that key, so a nameless row applied in part would
    # change the existing key's description or add a second key with the same value.
    nameless = f"key,description\n{key_value},imported without a name\n".encode()
    got = _refusal(lambda: ag.import_api_keys(body=nameless, format="csv", failOnWarnings=False))
    expected = ("BadRequestException", "Missing required column 'Name' ")
    assert got == expected, f"a CSV with no Name column answered {got!r}, expected {expected!r}"

    # A later import the listing must show bounds how far the listing may trail the refusal.
    control = f"name,key\n{other_name},{other_value}\n".encode()
    second = ag.import_api_keys(body=control, format="csv", failOnWarnings=True)
    other_ids = second.get("ids", [])
    for key_id in other_ids:
        ctx.on_cleanup(_drop_key(ag, key_id))
    assert len(other_ids) == 1, f"importing the control row returned {len(other_ids)} ids"
    listed = _listed_until(ag, values, {other_value: other_ids}, ctx)
    for key_id in set(listed[key_value]) - set(ids):
        ctx.on_cleanup(_drop_key(ag, key_id))
    assert listed[other_value] == other_ids, (
        f"the key listing holds {len(listed[other_value])} key(s) with the control value, expected 1"
    )
    assert listed[key_value] == ids, (
        f"after the refused import the listing holds {len(listed[key_value])} key(s) "
        "with its value, expected the 1 imported before it"
    )

    read = ag.get_api_key(apiKey=ids[0], includeValue=True)
    assert (read["name"], read["value"], read["enabled"]) == (key_name, key_value, True), (
        f"the imported key reads name={read['name']!r}, enabled={read['enabled']!r}, "
        f"value matches={read['value'] == key_value}"
    )
    assert read.get("description") == "imported with a name", (
        f"after the refused import the key's description is {read.get('description')!r}"
    )
    other = ag.get_api_key(apiKey=other_ids[0], includeValue=True)
    assert (other["name"], other["value"], other["enabled"]) == (other_name, other_value, True), (
        f"the control key reads name={other['name']!r}, enabled={other['enabled']!r}, "
        f"value matches={other['value'] == other_value}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
