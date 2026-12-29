from __future__ import annotations

from typing import Any

import pytest
from test_dns_apex_names import ZONE, RealShapeCPanel, WorkflowHarness, _b64

from reseller_mcp.cpanel import CPanelError
from reseller_mcp.dns_workflows import DNSWorkflows
from reseller_mcp.models import Preparation

TXT = ("mcptest-dup", "TXT", ["mcptest-value"])
OTHER = ("mcptest-other", "TXT", ["keep-me"])


class RenumberingCPanel(RealShapeCPanel):
    """Real-shape zone that behaves like cPanel after a removal.

    The lines are renumbered and the SOA serial goes up, so a test fails if the workflow
    reuses a line index or a serial from an earlier read.
    """

    def __init__(self, records: list[tuple[str, str, list[str]]], behavior: str = "normal") -> None:
        super().__init__(records)
        self.behavior = behavior
        self.removals = 0

    def _bump_serial(self) -> None:
        self.serial += 1
        soa = next(line for line in self.lines if line.get("record_type") == "SOA")
        soa["data_b64"][2] = _b64(str(self.serial))

    async def call(self, capability, account, arguments, *, retry_safe=False):
        if capability.id == "uapi.DNS.mass_edit_zone" and "remove" in arguments:
            assert arguments["serial"] == self.serial, "stale serial"
            self.writes.append(dict(arguments))
            if self.behavior == "ignore_removal":
                self._bump_serial()
                return {"status": 1}
            target = arguments["remove"]
            self.lines = [line for line in self.lines if line["line_index"] != target]
            for index, line in enumerate(self.lines):
                line["line_index"] = index
            self._bump_serial()
            self.removals += 1
            if self.behavior == "lose_first_response" and self.removals == 1:
                raise CPanelError(
                    "connection closed after removal",
                    code="UPSTREAM_NETWORK_ERROR",
                    retryable=True,
                )
            return {"status": 1}
        return await super().call(capability, account, arguments, retry_safe=retry_safe)


def _arguments(**extra: Any) -> dict[str, Any]:
    return {"zone": ZONE, "name": "mcptest-dup", "record_type": "TXT", "value": "mcptest-value"} | (
        extra
    )


async def _remove(cpanel: RealShapeCPanel, arguments: dict[str, Any]) -> tuple[dict, dict]:
    workflows = DNSWorkflows(WorkflowHarness(cpanel))
    before = await workflows.prepare_remove("acct", arguments)
    preparation = Preparation.model_construct(
        account="acct", arguments=arguments, before_state=before
    )
    return before, await workflows.execute_remove(preparation)


@pytest.mark.asyncio
async def test_duplicates_are_still_refused_by_default_with_a_hint() -> None:
    cpanel = RenumberingCPanel([TXT, TXT])
    workflows = DNSWorkflows(WorkflowHarness(cpanel))

    with pytest.raises(CPanelError) as error:
        await workflows.prepare_remove("acct", _arguments())

    assert error.value.code == "DNS_RECORD_NOT_UNIQUE"
    assert error.value.details == {"matches": 2}
    assert "duplicates=remove_all" in (error.value.hint or "")
    assert cpanel.writes == []


@pytest.mark.asyncio
async def test_missing_record_is_still_not_removable() -> None:
    cpanel = RenumberingCPanel([OTHER])
    workflows = DNSWorkflows(WorkflowHarness(cpanel))

    with pytest.raises(CPanelError) as error:
        await workflows.prepare_remove("acct", _arguments(duplicates="remove_all"))

    assert error.value.code == "DNS_RECORD_NOT_UNIQUE"
    assert error.value.details == {"matches": 0}


@pytest.mark.asyncio
async def test_unknown_duplicates_mode_is_rejected() -> None:
    workflows = DNSWorkflows(WorkflowHarness(RenumberingCPanel([TXT, TXT])))

    with pytest.raises(CPanelError) as error:
        await workflows.prepare_remove("acct", _arguments(duplicates="all"))

    assert error.value.code == "DNS_INVALID_VALUE"


@pytest.mark.asyncio
async def test_remove_all_removes_every_identical_copy_and_nothing_else() -> None:
    cpanel = RenumberingCPanel([TXT, OTHER, TXT, TXT])

    before, result = await _remove(cpanel, _arguments(duplicates="remove_all"))

    assert before["plan"]["copies"] == 3
    assert before["plan"]["remove_count"] == 3
    assert result["verified"] is True
    assert result["data"] == {
        "changed": True,
        "duplicates": "remove_all",
        "removed": 3,
        "remaining": 0,
    }
    assert cpanel.names() == [OTHER]
    assert len(cpanel.writes) == 3


@pytest.mark.asyncio
async def test_keep_one_keeps_the_earliest_copy() -> None:
    cpanel = RenumberingCPanel([OTHER, TXT, TXT, TXT])
    first_copy = next(
        line["line_index"] for line in cpanel.lines if line.get("dname_raw") == "mcptest-dup"
    )

    _, result = await _remove(cpanel, _arguments(duplicates="keep_one"))

    assert result["verified"] is True
    assert result["data"]["removed"] == 2
    assert result["data"]["remaining"] == 1
    assert cpanel.names() == [OTHER, TXT]
    kept = next(line for line in cpanel.lines if line.get("dname_raw") == "mcptest-dup")
    assert kept["line_index"] == first_copy


@pytest.mark.asyncio
async def test_keep_one_with_a_single_copy_changes_nothing() -> None:
    cpanel = RenumberingCPanel([TXT, OTHER])

    before, result = await _remove(cpanel, _arguments(duplicates="keep_one"))

    assert before["plan"]["remove_count"] == 0
    assert result["verified"] is True
    assert result["data"]["changed"] is False
    assert cpanel.writes == []


@pytest.mark.asyncio
async def test_remove_all_with_a_single_copy_removes_it() -> None:
    cpanel = RenumberingCPanel([TXT, OTHER])

    _, result = await _remove(cpanel, _arguments(duplicates="remove_all"))

    assert result["verified"] is True
    assert cpanel.names() == [OTHER]


@pytest.mark.asyncio
async def test_copies_added_after_prepare_are_left_alone() -> None:
    cpanel = RenumberingCPanel([TXT, TXT])
    workflows = DNSWorkflows(WorkflowHarness(cpanel))
    arguments = _arguments(duplicates="remove_all")
    before = await workflows.prepare_remove("acct", arguments)
    cpanel._append(*TXT, 14400)
    preparation = Preparation.model_construct(
        account="acct", arguments=arguments, before_state=before
    )

    result = await workflows.execute_remove(preparation)

    assert result["data"]["removed"] == 2
    assert result["data"]["remaining"] == 1
    assert result["verified"] is False
    assert cpanel.names() == [TXT]


@pytest.mark.asyncio
async def test_lost_removal_response_is_reconciled_without_extra_removal() -> None:
    cpanel = RenumberingCPanel([TXT, TXT, TXT, OTHER], behavior="lose_first_response")

    _, result = await _remove(cpanel, _arguments(duplicates="keep_one"))

    assert result["verified"] is True
    assert result["data"]["removed"] == 2
    assert cpanel.names() == [TXT, OTHER]
    assert any("reconciled" in warning for warning in result["warnings"])


@pytest.mark.asyncio
async def test_a_removal_that_does_not_take_effect_stops_unverified() -> None:
    cpanel = RenumberingCPanel([TXT, TXT], behavior="ignore_removal")

    _, result = await _remove(cpanel, _arguments(duplicates="remove_all"))

    assert result["verified"] is False
    assert len(cpanel.writes) == 1
    assert result["data"]["remaining"] == 2


@pytest.mark.asyncio
async def test_single_record_removal_keeps_the_original_plan() -> None:
    cpanel = RenumberingCPanel([TXT, OTHER])

    before, result = await _remove(cpanel, _arguments())

    assert "duplicates" not in before["plan"]
    assert result["verified"] is True
    assert cpanel.names() == [OTHER]
