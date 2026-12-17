from __future__ import annotations

import io
import re
import csv
import html
import json
import sqlite3
import threading
from typing import Any, Protocol

from .contracts import (
    PRIMARY_TABLE,
    ImportSourceFormat,
    PayloadValidationError,
    TemplateCategory,
    canonical_json,
    compute_sha256_hex,
    utc_now_iso,
)
from .zero_friction_importer_interactive_templates_schema import (
    AuditTrailEntry,
    CloudEventEnvelope,
    InteractiveTemplateSpec,
    NormalizedBlock,
    NormalizedDocumentAST,
    OnboardingProgressRecord,
)

_SCRIPT_TAG_RE = re.compile(r"<\s*script\b[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)
_STYLE_TAG_RE = re.compile(r"<\s*style\b[^>]*>.*?<\s*/\s*style\s*>", re.IGNORECASE | re.DOTALL)
_EVENT_HANDLER_RE = re.compile(r"\bon[a-z]+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", re.IGNORECASE)
_JS_URI_RE = re.compile(r"javascript\s*:", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")
_NUMBERED_ITEM_RE = re.compile(r"^(\d+)\.\s+(.*)$")
_CONFLUENCE_BLOCK_RE = re.compile(
    r"<(?P<tag>h1|h2|h3|p|li|blockquote)\b[^>]*>(?P<body>.*?)</(?P=tag)>"
    r"|<ac:structured-macro\b[^>]*ac:name=[\"'](?P<macro>[^\"']+)[\"'][^>]*>(?P<macro_body>.*?)</ac:structured-macro>",
    re.IGNORECASE | re.DOTALL,
)


def sanitize_text(raw: str) -> tuple[str, int]:
    """Deterministically remove unsafe script/style/event-handler/javascript URI tokens."""
    stripped = 0

    def _sub_count(pattern: re.Pattern[str], repl: str, text: str) -> str:
        nonlocal stripped
        updated, count = pattern.subn(repl, text)
        stripped += count
        return updated

    cleaned = raw
    cleaned = _sub_count(_SCRIPT_TAG_RE, "", cleaned)
    cleaned = _sub_count(_STYLE_TAG_RE, "", cleaned)
    cleaned = _sub_count(_EVENT_HANDLER_RE, "", cleaned)
    cleaned = _sub_count(_JS_URI_RE, "", cleaned)
    cleaned = html.unescape(cleaned)
    return cleaned.strip(), stripped


def _make_block_id(index: int, block_type: str, text: str) -> str:
    digest = compute_sha256_hex(f"{index}:{block_type}:{text}")
    return f"blk-{digest[:12]}"


class ExternalImporterClient(Protocol):
    """Protocol for an optional remote importer & template catalog backend."""

    def parse_source(
        self,
        *,
        source_format: ImportSourceFormat,
        source_name: str,
        raw_content: str,
    ) -> NormalizedDocumentAST: ...

    def list_templates(
        self,
        *,
        category: TemplateCategory | None = None,
    ) -> list[InteractiveTemplateSpec]: ...


class DeterministicContentImporter:
    """Zero-friction deterministic parser & sanitizer for Markdown, Notion, Confluence, and CSV."""

    def parse(
        self,
        *,
        source_format: ImportSourceFormat,
        source_name: str,
        raw_content: str,
    ) -> NormalizedDocumentAST:
        if not raw_content or not raw_content.strip():
            raise PayloadValidationError("Import content must not be empty")

        if source_format == ImportSourceFormat.MARKDOWN:
            return self._parse_markdown(source_name=source_name, raw_content=raw_content)
        if source_format == ImportSourceFormat.NOTION:
            return self._parse_notion(source_name=source_name, raw_content=raw_content)
        if source_format == ImportSourceFormat.CONFLUENCE:
            return self._parse_confluence(source_name=source_name, raw_content=raw_content)
        if source_format == ImportSourceFormat.CSV:
            return self._parse_csv(source_name=source_name, raw_content=raw_content)
        raise PayloadValidationError(f"Unsupported import source format: {source_format}")

    def _finalize_ast(
        self,
        *,
        source_format: ImportSourceFormat,
        title: str,
        blocks: list[NormalizedBlock],
        stripped_unsafe_tokens: int,
        warnings: list[str],
    ) -> NormalizedDocumentAST:
        if not blocks:
            raise PayloadValidationError("No importable content blocks found after sanitization")
        canonical = canonical_json([block.model_dump() for block in blocks])
        content_sha256 = compute_sha256_hex(f"{source_format.value}:{title}:{canonical}")
        return NormalizedDocumentAST(
            document_id=f"doc-{content_sha256[:16]}",
            title=title,
            source_format=source_format,
            blocks=blocks,
            sanitized=True,
            stripped_unsafe_tokens=stripped_unsafe_tokens,
            content_sha256=content_sha256,
            warnings=warnings,
        )

    def _parse_markdown(self, *, source_name: str, raw_content: str) -> NormalizedDocumentAST:
        blocks: list[NormalizedBlock] = []
        warnings: list[str] = []
        total_stripped = 0
        title = source_name
        in_code = False
        code_lang = ""
        code_lines: list[str] = []

        for raw_line in raw_content.splitlines():
            stripped_line = raw_line.strip()
            if stripped_line.startswith("```"):
                if not in_code:
                    in_code = True
                    code_lang = stripped_line[3:].strip()
                    code_lines = []
                else:
                    code_text, removed = sanitize_text("\n".join(code_lines))
                    total_stripped += removed
                    blocks.append(
                        NormalizedBlock(
                            block_id=_make_block_id(len(blocks), "code", code_text),
                            block_type="code",
                            text=code_text,
                            metadata={"language": code_lang or "plain"},
                        )
                    )
                    in_code = False
                    code_lang = ""
                    code_lines = []
                continue

            if in_code:
                code_lines.append(raw_line)
                continue

            if not stripped_line:
                continue

            cleaned, removed = sanitize_text(stripped_line)
            total_stripped += removed
            if not cleaned:
                continue

            if cleaned.startswith("### "):
                text = cleaned[4:].strip()
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), "heading_3", text),
                        block_type="heading_3",
                        text=text,
                        level=3,
                    )
                )
            elif cleaned.startswith("## "):
                text = cleaned[3:].strip()
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), "heading_2", text),
                        block_type="heading_2",
                        text=text,
                        level=2,
                    )
                )
            elif cleaned.startswith("# "):
                text = cleaned[2:].strip()
                if title == source_name and text:
                    title = text
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), "heading_1", text),
                        block_type="heading_1",
                        text=text,
                        level=1,
                    )
                )
            elif cleaned.startswith(("- [ ] ", "- [x] ", "- [X] ")):
                checked = cleaned[3].lower() == "x"
                text = cleaned[6:].strip()
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), "todo", text),
                        block_type="todo",
                        text=text,
                        checked=checked,
                    )
                )
            elif cleaned.startswith(("- ", "* ")):
                text = cleaned[2:].strip()
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), "bullet_list_item", text),
                        block_type="bullet_list_item",
                        text=text,
                    )
                )
            elif cleaned.startswith("> "):
                text = cleaned[2:].strip()
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), "quote", text),
                        block_type="quote",
                        text=text,
                    )
                )
            elif cleaned in {"---", "***", "___"}:
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), "divider", "---"),
                        block_type="divider",
                        text="",
                    )
                )
            else:
                num_match = _NUMBERED_ITEM_RE.match(cleaned)
                if num_match:
                    order = int(num_match.group(1))
                    text = num_match.group(2).strip()
                    blocks.append(
                        NormalizedBlock(
                            block_id=_make_block_id(len(blocks), "numbered_list_item", text),
                            block_type="numbered_list_item",
                            text=text,
                            metadata={"order": order},
                        )
                    )
                else:
                    blocks.append(
                        NormalizedBlock(
                            block_id=_make_block_id(len(blocks), "paragraph", cleaned),
                            block_type="paragraph",
                            text=cleaned,
                        )
                    )

        if in_code:
            warnings.append("Unclosed fenced code block auto-closed during normalization")
            code_text, removed = sanitize_text("\n".join(code_lines))
            total_stripped += removed
            blocks.append(
                NormalizedBlock(
                    block_id=_make_block_id(len(blocks), "code", code_text),
                    block_type="code",
                    text=code_text,
                    metadata={"language": code_lang or "plain"},
                )
            )

        return self._finalize_ast(
            source_format=ImportSourceFormat.MARKDOWN,
            title=title,
            blocks=blocks,
            stripped_unsafe_tokens=total_stripped,
            warnings=warnings,
        )

    def _parse_notion(self, *, source_name: str, raw_content: str) -> NormalizedDocumentAST:
        stripped = raw_content.strip()
        if not stripped.startswith("{"):
            md_ast = self._parse_markdown(source_name=source_name, raw_content=raw_content)
            return NormalizedDocumentAST(
                document_id=md_ast.document_id,
                title=md_ast.title,
                source_format=ImportSourceFormat.NOTION,
                blocks=md_ast.blocks,
                sanitized=md_ast.sanitized,
                stripped_unsafe_tokens=md_ast.stripped_unsafe_tokens,
                content_sha256=compute_sha256_hex(f"notion:{md_ast.content_sha256}"),
                warnings=[*md_ast.warnings, "Parsed Notion export using Markdown fallback"],
            )

        try:
            payload = json.loads(stripped)
        except ValueError as exc:
            raise PayloadValidationError("Invalid Notion JSON export payload") from exc

        if not isinstance(payload, dict):
            raise PayloadValidationError("Notion JSON export root must be an object")

        raw_title = str(payload.get("title") or source_name)
        title, total_stripped = sanitize_text(raw_title)
        title = title or source_name
        raw_blocks = payload.get("blocks") or payload.get("children") or []
        if not isinstance(raw_blocks, list):
            raise PayloadValidationError("Notion JSON blocks/children must be a list")

        blocks: list[NormalizedBlock] = []
        warnings: list[str] = []
        type_map = {
            "heading_1": ("heading_1", 1),
            "heading_2": ("heading_2", 2),
            "heading_3": ("heading_3", 3),
            "paragraph": ("paragraph", 0),
            "bulleted_list_item": ("bullet_list_item", 0),
            "bullet_list_item": ("bullet_list_item", 0),
            "numbered_list_item": ("numbered_list_item", 0),
            "to_do": ("todo", 0),
            "todo": ("todo", 0),
            "callout": ("callout", 0),
            "code": ("code", 0),
            "quote": ("quote", 0),
        }

        for item in raw_blocks:
            if not isinstance(item, dict):
                warnings.append("Skipped non-object Notion block entry")
                continue
            raw_type = str(item.get("type", "paragraph"))
            norm_type, level = type_map.get(raw_type, ("paragraph", 0))
            text_val = item.get("text")
            if text_val is None and isinstance(item.get(raw_type), dict):
                rich_text = item[raw_type].get("rich_text", [])
                if isinstance(rich_text, list):
                    text_val = "".join(str(seg.get("plain_text", "")) for seg in rich_text if isinstance(seg, dict))
            cleaned, removed = sanitize_text(str(text_val or ""))
            total_stripped += removed
            checked_val: bool | None = None
            if norm_type == "todo":
                checked_val = bool(item.get("checked", False))
            metadata: dict[str, Any] = {}
            if "icon" in item:
                metadata["icon"] = str(item["icon"])
            if "language" in item:
                metadata["language"] = str(item["language"])
            blocks.append(
                NormalizedBlock(
                    block_id=_make_block_id(len(blocks), norm_type, cleaned),
                    block_type=norm_type,
                    text=cleaned,
                    level=level,
                    checked=checked_val,
                    metadata=metadata,
                )
            )

        return self._finalize_ast(
            source_format=ImportSourceFormat.NOTION,
            title=title,
            blocks=blocks,
            stripped_unsafe_tokens=total_stripped,
            warnings=warnings,
        )

    def _parse_confluence(self, *, source_name: str, raw_content: str) -> NormalizedDocumentAST:
        sanitized_doc, total_stripped = sanitize_text(raw_content)
        blocks: list[NormalizedBlock] = []
        warnings: list[str] = []
        title = source_name

        tag_to_block = {
            "h1": ("heading_1", 1),
            "h2": ("heading_2", 2),
            "h3": ("heading_3", 3),
            "p": ("paragraph", 0),
            "li": ("bullet_list_item", 0),
            "blockquote": ("quote", 0),
        }

        for match in _CONFLUENCE_BLOCK_RE.finditer(sanitized_doc):
            tag = match.group("tag")
            macro = match.group("macro")
            if tag:
                norm_type, level = tag_to_block[tag.lower()]
                plain = _HTML_TAG_RE.sub("", match.group("body")).strip()
                if not plain:
                    continue
                if norm_type == "heading_1" and title == source_name:
                    title = plain
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), norm_type, plain),
                        block_type=norm_type,
                        text=plain,
                        level=level,
                    )
                )
            elif macro:
                macro_name = macro.lower()
                plain = _HTML_TAG_RE.sub("", match.group("macro_body")).strip()
                norm_type = "code" if macro_name == "code" else "callout"
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(len(blocks), norm_type, plain),
                        block_type=norm_type,
                        text=plain,
                        metadata={"macro": macro_name},
                    )
                )

        if not blocks:
            fallback_plain = _HTML_TAG_RE.sub("", sanitized_doc).strip()
            if fallback_plain:
                warnings.append("Confluence content had no structured tags; imported as paragraph")
                blocks.append(
                    NormalizedBlock(
                        block_id=_make_block_id(0, "paragraph", fallback_plain),
                        block_type="paragraph",
                        text=fallback_plain,
                    )
                )

        return self._finalize_ast(
            source_format=ImportSourceFormat.CONFLUENCE,
            title=title,
            blocks=blocks,
            stripped_unsafe_tokens=total_stripped,
            warnings=warnings,
        )

    def _parse_csv(self, *, source_name: str, raw_content: str) -> NormalizedDocumentAST:
        reader = csv.reader(io.StringIO(raw_content.strip()))
        rows = [row for row in reader if any(cell.strip() for cell in row)]
        if not rows:
            raise PayloadValidationError("CSV import contains no data rows")

        headers: list[str] = []
        total_stripped = 0
        for idx, raw_cell in enumerate(rows[0]):
            clean_cell, removed = sanitize_text(raw_cell)
            total_stripped += removed
            headers.append(clean_cell or f"col_{idx + 1}")

        blocks: list[NormalizedBlock] = []
        warnings: list[str] = []
        header_text = " | ".join(headers)
        blocks.append(
            NormalizedBlock(
                block_id=_make_block_id(0, "table_row", header_text),
                block_type="table_row",
                text=header_text,
                metadata={"is_header": True, "columns": headers},
            )
        )

        for row_idx, raw_row in enumerate(rows[1:], start=1):
            cleaned_cells: list[str] = []
            for cell in raw_row:
                clean_cell, removed = sanitize_text(cell)
                total_stripped += removed
                cleaned_cells.append(clean_cell)
            if len(cleaned_cells) != len(headers):
                warnings.append(f"Row {row_idx} column count normalized to {len(headers)}")
                if len(cleaned_cells) < len(headers):
                    cleaned_cells.extend([""] * (len(headers) - len(cleaned_cells)))
                else:
                    cleaned_cells = cleaned_cells[: len(headers)]
            row_map = dict(zip(headers, cleaned_cells, strict=True))
            row_text = " | ".join(cleaned_cells)
            blocks.append(
                NormalizedBlock(
                    block_id=_make_block_id(len(blocks), "table_row", row_text),
                    block_type="table_row",
                    text=row_text,
                    metadata={"is_header": False, "row_index": row_idx, "cells": row_map},
                )
            )

        return self._finalize_ast(
            source_format=ImportSourceFormat.CSV,
            title=source_name,
            blocks=blocks,
            stripped_unsafe_tokens=total_stripped,
            warnings=warnings,
        )


class LocalFallbackTemplateCatalog:
    """Built-in interactive starter template catalog used directly and in degraded fallback mode."""

    def __init__(self) -> None:
        self._templates: dict[str, InteractiveTemplateSpec] = {
            spec.template_id: spec for spec in self._build_builtin_templates()
        }

    @staticmethod
    def _build_builtin_templates() -> list[InteractiveTemplateSpec]:
        return [
            InteractiveTemplateSpec(
                template_id="tpl-product-wiki",
                name="Product Knowledge Wiki",
                category=TemplateCategory.PRODUCT_WIKI,
                description="Interactive handbook for product specs, architecture, and team onboarding.",
                estimated_setup_ms=280.0,
                variables=["workspace_name", "team_lead"],
                tags=["wiki", "onboarding", "handbook"],
                blocks=[
                    NormalizedBlock(
                        block_id="tpl-pw-01",
                        block_type="heading_1",
                        text="{{workspace_name}} Product Wiki",
                        level=1,
                    ),
                    NormalizedBlock(
                        block_id="tpl-pw-02",
                        block_type="callout",
                        text="Maintained by {{team_lead}}. Start here to explore imported docs.",
                        metadata={"icon": "book"},
                    ),
                    NormalizedBlock(
                        block_id="tpl-pw-03",
                        block_type="todo",
                        text="Review imported pages and pin key guides",
                        checked=False,
                    ),
                ],
            ),
            InteractiveTemplateSpec(
                template_id="tpl-project-tracker",
                name="Zero-Friction Sprint & Project Tracker",
                category=TemplateCategory.PROJECT_TRACKER,
                description="Milestone roadmap, sprint checklist, and risk register ready in under 1 second.",
                estimated_setup_ms=310.0,
                variables=["workspace_name", "sprint_name"],
                tags=["sprint", "roadmap", "tracker"],
                blocks=[
                    NormalizedBlock(
                        block_id="tpl-pt-01",
                        block_type="heading_1",
                        text="{{workspace_name}} — {{sprint_name}}",
                        level=1,
                    ),
                    NormalizedBlock(
                        block_id="tpl-pt-02",
                        block_type="todo",
                        text="Confirm imported tasks and assign owners",
                        checked=False,
                    ),
                    NormalizedBlock(
                        block_id="tpl-pt-03",
                        block_type="paragraph",
                        text="Track deliverables, blockers, and release readiness below.",
                    ),
                ],
            ),
            InteractiveTemplateSpec(
                template_id="tpl-meeting-notes",
                name="Interactive Meeting Hub",
                category=TemplateCategory.MEETING_NOTES,
                description="Structured agenda, decision log, and action items with automatic owner tags.",
                estimated_setup_ms=220.0,
                variables=["workspace_name", "cadence"],
                tags=["meetings", "decisions", "notes"],
                blocks=[
                    NormalizedBlock(
                        block_id="tpl-mn-01",
                        block_type="heading_1",
                        text="{{workspace_name}} {{cadence}} Sync",
                        level=1,
                    ),
                    NormalizedBlock(
                        block_id="tpl-mn-02",
                        block_type="bullet_list_item",
                        text="Key decisions captured during session",
                    ),
                    NormalizedBlock(
                        block_id="tpl-mn-03",
                        block_type="todo",
                        text="Follow up on imported action items",
                        checked=False,
                    ),
                ],
            ),
            InteractiveTemplateSpec(
                template_id="tpl-crm-pipeline",
                name="Lightweight CRM Pipeline",
                category=TemplateCategory.CRM_PIPELINE,
                description="Account tracker and deal stages optimized for CSV imports.",
                estimated_setup_ms=340.0,
                variables=["workspace_name", "region"],
                tags=["crm", "sales", "csv"],
                blocks=[
                    NormalizedBlock(
                        block_id="tpl-crm-01",
                        block_type="heading_1",
                        text="{{workspace_name}} CRM ({{region}})",
                        level=1,
                    ),
                    NormalizedBlock(
                        block_id="tpl-crm-02",
                        block_type="callout",
                        text="CSV accounts are automatically mapped into structured pipeline rows.",
                        metadata={"icon": "briefcase"},
                    ),
                ],
            ),
            InteractiveTemplateSpec(
                template_id="tpl-engineering-rfc",
                name="Engineering RFC & Design Doc",
                category=TemplateCategory.ENGINEERING_RFC,
                description="Architecture proposal template with trade-offs, security, and rollout plan.",
                estimated_setup_ms=260.0,
                variables=["workspace_name", "service_name"],
                tags=["engineering", "rfc", "design"],
                blocks=[
                    NormalizedBlock(
                        block_id="tpl-rfc-01",
                        block_type="heading_1",
                        text="RFC: {{service_name}} in {{workspace_name}}",
                        level=1,
                    ),
                    NormalizedBlock(
                        block_id="tpl-rfc-02",
                        block_type="heading_2",
                        text="Context & Goals",
                        level=2,
                    ),
                    NormalizedBlock(
                        block_id="tpl-rfc-03",
                        block_type="paragraph",
                        text="Summarize architectural constraints and SLA targets.",
                    ),
                ],
            ),
        ]

    def list_templates(
        self,
        *,
        category: TemplateCategory | None = None,
    ) -> list[InteractiveTemplateSpec]:
        templates = list(self._templates.values())
        if category is not None:
            templates = [tpl for tpl in templates if tpl.category == category]
        return sorted(templates, key=lambda spec: spec.template_id)

    def get_template(self, template_id: str) -> InteractiveTemplateSpec | None:
        return self._templates.get(template_id)

    def instantiate_template(
        self,
        *,
        template_id: str,
        variables: dict[str, str],
        workspace_name: str,
    ) -> list[NormalizedBlock]:
        spec = self.get_template(template_id)
        if spec is None:
            raise KeyError(template_id)

        resolved_vars: dict[str, str] = {"workspace_name": workspace_name}
        for key, value in variables.items():
            clean_val, _ = sanitize_text(str(value))
            resolved_vars[key] = clean_val

        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            return resolved_vars.get(var_name, f"[{var_name}]")

        instantiated: list[NormalizedBlock] = []
        for idx, block in enumerate(spec.blocks):
            rendered_text = _TEMPLATE_VAR_RE.sub(_replace, block.text)
            instantiated.append(
                NormalizedBlock(
                    block_id=_make_block_id(idx, block.block_type, f"{template_id}:{rendered_text}"),
                    block_type=block.block_type,
                    text=rendered_text,
                    level=block.level,
                    checked=block.checked,
                    metadata={**block.metadata, "template_id": template_id},
                )
            )
        return instantiated


class ExternalImporterGateway:
    """Routes import & template calls to an external backend with automatic degraded fallback."""

    def __init__(
        self,
        *,
        external_client: ExternalImporterClient | None = None,
        local_importer: DeterministicContentImporter | None = None,
        local_catalog: LocalFallbackTemplateCatalog | None = None,
        force_degraded: bool = False,
    ) -> None:
        self._external_client = external_client
        self._local_importer = local_importer or DeterministicContentImporter()
        self._local_catalog = local_catalog or LocalFallbackTemplateCatalog()
        self._force_degraded = force_degraded

    @property
    def local_catalog(self) -> LocalFallbackTemplateCatalog:
        return self._local_catalog

    def parse_source(
        self,
        *,
        source_format: ImportSourceFormat,
        source_name: str,
        raw_content: str,
    ) -> tuple[NormalizedDocumentAST, bool, str | None]:
        if self._external_client is not None and not self._force_degraded:
            try:
                ast = self._external_client.parse_source(
                    source_format=source_format,
                    source_name=source_name,
                    raw_content=raw_content,
                )
                return ast, False, None
            except (ConnectionError, TimeoutError, RuntimeError, OSError) as exc:
                ast = self._local_importer.parse(
                    source_format=source_format,
                    source_name=source_name,
                    raw_content=raw_content,
                )
                return ast, True, f"external_importer_unavailable: {exc}"

        ast = self._local_importer.parse(
            source_format=source_format,
            source_name=source_name,
            raw_content=raw_content,
        )
        if self._force_degraded:
            return ast, True, "forced_degraded_fallback"
        return ast, False, None

    def list_templates(
        self,
        *,
        category: TemplateCategory | None = None,
    ) -> tuple[list[InteractiveTemplateSpec], bool, str | None]:
        if self._external_client is not None and not self._force_degraded:
            try:
                templates = self._external_client.list_templates(category=category)
                return templates, False, None
            except (ConnectionError, TimeoutError, RuntimeError, OSError) as exc:
                return (
                    self._local_catalog.list_templates(category=category),
                    True,
                    f"external_catalog_unavailable: {exc}",
                )

        templates = self._local_catalog.list_templates(category=category)
        if self._force_degraded:
            return templates, True, "forced_degraded_fallback"
        return templates, False, None


class SQLiteFallbackStateStore:
    """Thread-safe SQLite persistence for onboarding progress, hash-chained audit, idempotency, and events."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE} (
                    progress_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    owner_subject TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    version INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE}_tenant
                    ON {PRIMARY_TABLE} (tenant_id, updated_at);

                CREATE TABLE IF NOT EXISTS open_notion_onboarding_audit_f19 (
                    entry_id TEXT PRIMARY KEY,
                    progress_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_onboarding_audit_progress
                    ON open_notion_onboarding_audit_f19 (progress_id, sequence);

                CREATE TABLE IF NOT EXISTS open_notion_onboarding_idempotency_f19 (
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, idempotency_key)
                );

                CREATE TABLE IF NOT EXISTS open_notion_onboarding_events_f19 (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    progress_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_onboarding_events_tenant
                    ON open_notion_onboarding_events_f19 (tenant_id, created_at);
                """
            )
            self._conn.commit()

    def save_progress(self, record: OnboardingProgressRecord) -> None:
        payload_json = record.model_dump_json()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {PRIMARY_TABLE} (
                    progress_id, tenant_id, owner_subject, stage, payload_json, created_at, updated_at, version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(progress_id) DO UPDATE SET
                    stage = excluded.stage,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at,
                    version = excluded.version
                """,
                (
                    record.progress_id,
                    record.tenant_id,
                    record.owner_subject,
                    record.stage.value,
                    payload_json,
                    record.created_at,
                    record.updated_at,
                    record.version,
                ),
            )
            self._conn.commit()

    def get_progress(self, progress_id: str) -> OnboardingProgressRecord | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE} WHERE progress_id = ?",
                (progress_id,),
            ).fetchone()
        if row is None:
            return None
        return OnboardingProgressRecord.model_validate_json(str(row["payload_json"]))

    def list_progress(self, tenant_id: str) -> list[OnboardingProgressRecord]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload_json FROM {PRIMARY_TABLE} WHERE tenant_id = ? ORDER BY created_at ASC",
                (tenant_id,),
            ).fetchall()
        return [OnboardingProgressRecord.model_validate_json(str(row["payload_json"])) for row in rows]

    def append_audit_entry(self, entry: AuditTrailEntry) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_onboarding_audit_f19 (
                    entry_id, progress_id, tenant_id, sequence, payload_json, entry_hash, prev_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.entry_id,
                    entry.progress_id,
                    entry.tenant_id,
                    entry.sequence,
                    entry.model_dump_json(),
                    entry.entry_hash,
                    entry.prev_hash,
                ),
            )
            self._conn.commit()

    def list_audit_entries(self, progress_id: str) -> list[AuditTrailEntry]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT payload_json FROM open_notion_onboarding_audit_f19
                WHERE progress_id = ?
                ORDER BY sequence ASC
                """,
                (progress_id,),
            ).fetchall()
        return [AuditTrailEntry.model_validate_json(str(row["payload_json"])) for row in rows]

    def get_idempotency_record(self, tenant_id: str, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT request_hash, response_json FROM open_notion_onboarding_idempotency_f19
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        parsed: dict[str, Any] = json.loads(str(row["response_json"]))
        return str(row["request_hash"]), parsed

    def save_idempotency_record(
        self,
        tenant_id: str,
        idempotency_key: str,
        request_hash: str,
        response_payload: dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_onboarding_idempotency_f19 (
                    tenant_id, idempotency_key, request_hash, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    idempotency_key,
                    request_hash,
                    canonical_json(response_payload),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    def append_event(self, event: CloudEventEnvelope) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO open_notion_onboarding_events_f19 (
                    event_id, tenant_id, progress_id, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.tenantid,
                    event.subject,
                    event.model_dump_json(),
                    event.time,
                ),
            )
            self._conn.commit()

    def list_events(self, tenant_id: str, progress_id: str | None = None) -> list[CloudEventEnvelope]:
        with self._lock:
            if progress_id is None:
                rows = self._conn.execute(
                    """
                    SELECT payload_json FROM open_notion_onboarding_events_f19
                    WHERE tenant_id = ?
                    ORDER BY created_at ASC
                    """,
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT payload_json FROM open_notion_onboarding_events_f19
                    WHERE tenant_id = ? AND progress_id = ?
                    ORDER BY created_at ASC
                    """,
                    (tenant_id, progress_id),
                ).fetchall()
        return [CloudEventEnvelope.model_validate_json(str(row["payload_json"])) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
