from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .cpanel import CPanelError
from .models import ApiFamily, Capability, Preparation, Risk, Role

if TYPE_CHECKING:
    from .harness import Harness

TRASH_DIR = ".trash"
# cPanel keeps the restore metadata of the trash in this file; it is not a trashed item.
RESTORE_INDEX = ".trash_restore"


class TrashWorkflows:
    """Permanent purge of the account trash (``~/.trash``), bound to what the prepare showed.

    UAPI ``Fileman::empty_trash`` takes no arguments and removes everything in the trash. The
    prepare lists the items (dot files included) so the approval covers a known set, and the
    execute refuses when that set changed in between: an item trashed after the approval is
    never purged by it.
    """

    def __init__(self, harness: Harness):
        self.harness = harness

    async def prepare_empty(self, account: str | None, arguments: dict[str, Any]) -> dict[str, Any]:
        if not account:
            raise CPanelError("trash workflows require an account", code="ACCOUNT_REQUIRED")
        items = await self._items(account)
        return {
            "trash": TRASH_DIR,
            "items": items,
            "count": len(items),
            "total_bytes": sum(item["size"] for item in items),
            "plan": {"operation": "purge" if items else "noop"},
        }

    async def execute_empty(self, preparation: Preparation) -> dict[str, Any]:
        account = preparation.account
        before = preparation.before_state or {}
        approved = self._keys(before.get("items", []))
        current = await self._items(account)
        if self._keys(current) != approved:
            approved_names = {name for name, _ in approved}
            current_names = self._names(current)
            raise CPanelError(
                "the trash changed after the preparation",
                code="TRASH_CHANGED",
                category="validation",
                details={
                    "added": sorted(current_names - approved_names),
                    "gone": sorted(approved_names - current_names),
                    "modified": sorted(
                        name for name, _ in self._keys(current) - approved if name in approved_names
                    ),
                },
                hint="Prepare the purge again to approve the current contents of the trash.",
            )
        if not current:
            return {
                "data": {"changed": False, "purged": 0, "remaining": []},
                "after_state": [],
                "verified": True,
                "warnings": [],
            }

        warnings: list[str] = []
        failure: CPanelError | None = None
        try:
            await self.harness.cpanel.call(self._capability(), account, {}, retry_safe=False)
        except CPanelError as exc:
            if exc.code == "UPSTREAM_NETWORK_ERROR":
                warnings.append("the purge response was lost; state was read again from cPanel")
            else:
                # cPanel removes what it can, then fails naming the items it left.
                failure = exc
        try:
            after = await self._items(account)
        except CPanelError as exc:
            if exc.code != "UPSTREAM_NETWORK_ERROR":
                raise
            raise self._unknown_write_error() from exc

        remaining = sorted(self._names(after))
        verified = failure is None and not remaining
        if failure is not None:
            warnings.append(f"cPanel reported a partial purge: {failure}")
        elif remaining:
            warnings.append("items are still in the trash after the purge")
        return {
            "data": {
                "changed": len(after) < len(current),
                "purged": len(current) - len(after),
                "remaining": remaining,
            },
            "after_state": after,
            "verified": verified,
            "warnings": warnings,
        }

    async def _items(self, account: str | None) -> list[dict[str, Any]]:
        listing = self.harness._get_capability("api2.Fileman.listfiles")
        result = await self.harness.cpanel.call(
            listing, account, {"dir": TRASH_DIR, "showdotfiles": 1}, retry_safe=True
        )
        items: list[dict[str, Any]] = []
        for entry in result if isinstance(result, list) else []:
            if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
                continue
            if entry["file"] in {".", "..", RESTORE_INDEX}:
                continue
            items.append(
                {
                    "name": entry["file"],
                    "type": entry.get("type"),
                    "size": self._size(entry.get("size")),
                    "mtime": entry.get("mtime"),
                }
            )
        return sorted(items, key=lambda item: item["name"])

    @staticmethod
    def _names(items: list[dict[str, Any]]) -> set[str]:
        return {str(item["name"]) for item in items}

    @staticmethod
    def _keys(items: list[dict[str, Any]]) -> set[tuple[str, str]]:
        """What the approval binds: each item by name and modification time."""
        return {(str(item["name"]), str(item.get("mtime"))) for item in items}

    @staticmethod
    def _size(value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _capability() -> Capability:
        return Capability(
            id="uapi.Fileman.empty_trash",
            api=ApiFamily.UAPI,
            module="Fileman",
            function="empty_trash",
            title="empty_trash",
            description="Internal typed workflow operation.",
            risk=Risk.DESTRUCTIVE,
            required_role=Role.OPERATOR,
            upstream_profile="operator",
            input_schema={"type": "object", "additionalProperties": False},
            schema_source="official_cpanel_docs",
            curated=True,
        )

    @staticmethod
    def _unknown_write_error() -> CPanelError:
        return CPanelError(
            "trash purge outcome could not be reconciled",
            code="TRASH_WRITE_STATE_UNKNOWN",
            details={"state_unknown": True},
            retryable=False,
            hint="List .trash with showdotfiles=1 before preparing the purge again.",
        )
