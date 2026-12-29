from __future__ import annotations

from typing import Any

import pytest

from reseller_mcp.catalog import Catalog
from reseller_mcp.cpanel import CPanelError
from reseller_mcp.harness import HarnessError
from reseller_mcp.models import Preparation, Risk, Role
from reseller_mcp.trash_workflows import TrashWorkflows

HOME = "/home2/acct"


def _entry(name: str, kind: str = "file", size: str = "4", mtime: int = 1789412434) -> dict:
    """One listfiles entry in the shape cPanel API 2 really returns (size is a string)."""
    return {
        "absdir": f"{HOME}/.trash",
        "file": name,
        "fullpath": f"{HOME}/.trash/{name}",
        "path": f"{HOME}/.trash",
        "type": kind,
        "size": size,
        "humansize": "4 KB" if kind == "dir" else f"{size} de bytes",
        "mtime": mtime,
        "ctime": mtime,
        "nicemode": "0755" if kind == "dir" else "0644",
        "exists": 1,
    }


class TrashCPanel:
    """listfiles of ~/.trash plus UAPI Fileman::empty_trash.

    The trash always holds the hidden .trash_restore index, which listfiles shows only with
    showdotfiles=1 and empty_trash leaves in place.
    """

    def __init__(self, items: list[dict[str, Any]], behavior: str = "normal") -> None:
        self.items = list(items)
        self.behavior = behavior
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call(self, capability, account, arguments, *, retry_safe=False):
        name = capability.id.rsplit(".", 1)[-1]
        self.calls.append((name, dict(arguments)))
        if name == "listfiles":
            assert arguments == {"dir": ".trash", "showdotfiles": 1}
            return [_entry(".trash_restore", size="160"), *self.items]
        if name == "empty_trash":
            assert arguments == {}
            if self.behavior == "partial":
                self.items = [item for item in self.items if item["file"] == "locked"]
                raise CPanelError(
                    "The system could not remove: locked", code="UPSTREAM_OPERATION_FAILED"
                )
            if self.behavior == "refuse":
                raise CPanelError("The trash is a symbolic link.", code="UPSTREAM_OPERATION_FAILED")
            self.items = []
            if self.behavior == "lose_response":
                raise CPanelError("connection lost", code="UPSTREAM_NETWORK_ERROR")
            return {"status": 1, "data": None}
        raise AssertionError(f"unexpected call: {name}")

    def purges(self) -> int:
        return len([call for call in self.calls if call[0] == "empty_trash"])


class WorkflowHarness:
    def __init__(self, cpanel: TrashCPanel) -> None:
        self.cpanel = cpanel

    def _get_capability(self, capability_id: str) -> Any:
        return type("CapabilityRef", (), {"id": capability_id})()


ITEMS = [_entry("reports", kind="dir", size="4096"), _entry("old.html"), _entry(".hidden")]


async def _empty(cpanel: TrashCPanel) -> tuple[dict[str, Any], dict[str, Any]]:
    workflows = TrashWorkflows(WorkflowHarness(cpanel))
    before = await workflows.prepare_empty("acct", {})
    preparation = Preparation.model_construct(account="acct", arguments={}, before_state=before)
    return before, await workflows.execute_empty(preparation)


@pytest.mark.asyncio
async def test_prepare_lists_hidden_items_but_not_the_restore_index() -> None:
    workflows = TrashWorkflows(WorkflowHarness(TrashCPanel(ITEMS)))

    before = await workflows.prepare_empty("acct", {})

    assert [item["name"] for item in before["items"]] == [".hidden", "old.html", "reports"]
    assert before["count"] == 3
    assert before["total_bytes"] == 4096 + 4 + 4
    assert before["plan"] == {"operation": "purge"}


@pytest.mark.asyncio
async def test_purge_empties_the_trash_and_is_verified() -> None:
    cpanel = TrashCPanel(ITEMS)

    _, result = await _empty(cpanel)

    assert result["verified"] is True
    assert result["data"] == {"changed": True, "purged": 3, "remaining": []}
    assert cpanel.purges() == 1


@pytest.mark.asyncio
async def test_an_empty_trash_is_a_noop_without_a_purge() -> None:
    cpanel = TrashCPanel([])

    before, result = await _empty(cpanel)

    assert before["plan"] == {"operation": "noop"}
    assert result["verified"] is True
    assert result["data"]["changed"] is False
    assert cpanel.purges() == 0


@pytest.mark.asyncio
async def test_an_item_trashed_after_the_prepare_blocks_the_purge() -> None:
    cpanel = TrashCPanel(ITEMS)
    workflows = TrashWorkflows(WorkflowHarness(cpanel))
    before = await workflows.prepare_empty("acct", {})
    cpanel.items.append(_entry("new-after-approval.php"))
    preparation = Preparation.model_construct(account="acct", arguments={}, before_state=before)

    with pytest.raises(CPanelError) as error:
        await workflows.execute_empty(preparation)

    assert error.value.code == "TRASH_CHANGED"
    assert error.value.details["added"] == ["new-after-approval.php"]
    assert cpanel.purges() == 0


@pytest.mark.asyncio
async def test_an_item_replaced_under_the_same_name_blocks_the_purge() -> None:
    cpanel = TrashCPanel([_entry("old.html", mtime=100)])
    workflows = TrashWorkflows(WorkflowHarness(cpanel))
    before = await workflows.prepare_empty("acct", {})
    cpanel.items = [_entry("old.html", mtime=200)]
    preparation = Preparation.model_construct(account="acct", arguments={}, before_state=before)

    with pytest.raises(CPanelError) as error:
        await workflows.execute_empty(preparation)

    assert error.value.code == "TRASH_CHANGED"
    assert error.value.details["modified"] == ["old.html"]
    assert cpanel.purges() == 0


@pytest.mark.asyncio
async def test_a_partial_purge_reports_what_was_left() -> None:
    cpanel = TrashCPanel([*ITEMS, _entry("locked")], behavior="partial")

    _, result = await _empty(cpanel)

    assert result["verified"] is False
    assert result["data"] == {"changed": True, "purged": 3, "remaining": ["locked"]}
    assert any("partial purge" in warning for warning in result["warnings"])


@pytest.mark.asyncio
async def test_a_refused_purge_changes_nothing_and_is_not_verified() -> None:
    cpanel = TrashCPanel(ITEMS, behavior="refuse")

    _, result = await _empty(cpanel)

    assert result["verified"] is False
    assert result["data"]["changed"] is False
    assert result["data"]["remaining"] == [".hidden", "old.html", "reports"]


@pytest.mark.asyncio
async def test_a_lost_response_is_reconciled_from_the_listing() -> None:
    cpanel = TrashCPanel(ITEMS, behavior="lose_response")

    _, result = await _empty(cpanel)

    assert result["verified"] is True
    assert result["data"]["purged"] == 3
    assert cpanel.purges() == 1
    assert any("read again" in warning for warning in result["warnings"])


def test_the_capability_is_destructive_admin_only_and_takes_no_arguments(tmp_path) -> None:
    capability = {c.id: c for c in Catalog(tmp_path / "missing.json").load()}[
        "workflow.trash_empty"
    ]
    assert (capability.risk, capability.required_role) == (Risk.DESTRUCTIVE, Role.ADMIN)
    assert capability.upstream_profile == "operator"
    assert capability.input_schema["properties"] == {}
    assert capability.input_schema["additionalProperties"] is False


@pytest.mark.asyncio
async def test_purge_runs_through_the_harness_with_the_confirmation_phrase(harness, admin) -> None:
    harness.cpanel = TrashCPanel(ITEMS)
    prepared = await harness.prepare_action(admin, "workflow.trash_empty", "acctalpha", {})

    assert prepared["risk"] == "destructive"
    assert prepared["confirmation_phrase"] == "CONFIRM trash_empty acctalpha"
    assert prepared["before_state"]["count"] == 3
    with pytest.raises(HarnessError) as error:
        await harness.execute_action(admin, prepared["preparation_id"], "wrong")
    assert error.value.code == "CONFIRMATION_REQUIRED"
    assert harness.cpanel.purges() == 0

    result = await harness.execute_action(
        admin, prepared["preparation_id"], prepared["confirmation_phrase"]
    )
    assert (result.ok, result.verified) == (True, True)
    assert harness.cpanel.items == []


@pytest.mark.asyncio
async def test_unexpected_arguments_are_rejected_by_the_schema(harness, admin) -> None:
    harness.cpanel = TrashCPanel(ITEMS)

    with pytest.raises(HarnessError) as error:
        await harness.prepare_action(admin, "workflow.trash_empty", "acctalpha", {"older_than": 30})

    assert error.value.code == "INVALID_ARGUMENTS"
