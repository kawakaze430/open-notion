"""Deterministic AST-to-HTML serializer with XSS sanitization and tenant branding."""

from __future__ import annotations

import re
import html
import json
import hashlib
from typing import Any

from pydantic import BaseModel, ConfigDict

from .contracts import (
    MAX_AST_NODES,
    MAX_HTML_BYTES,
    AstNode,
    PdfExportRequest,
    TenantBrandingConfig,
    ValidationDomainError,
)

_SCRIPT_BLOCK_RE = re.compile(r"<\s*(script|style|iframe|object|embed|svg)\b[^>]*>.*?<\s*/\s*\1\s*>", re.I | re.S)
_STANDALONE_DANGEROUS_TAG_RE = re.compile(r"<\s*/?\s*(script|style|iframe|object|embed|svg)\b[^>]*>", re.I)
_EVENT_HANDLER_RE = re.compile(r"\bon[a-z]+\s*=", re.I)
_DANGEROUS_SCHEME_RE = re.compile(r"(javascript|vbscript|data\s*:\s*text/html)\s*:", re.I)
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{3}(?:[0-9A-Fa-f]{3}|[0-9A-Fa-f]{5})?$")
_SAFE_URL_RE = re.compile(r"^https?://[^\s\"'<>]+$", re.I)
_SAFE_FONT_RE = re.compile(r"^[A-Za-z0-9 ,._-]+$")


def canonical_sha256(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over a JSON-serializable payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sanitize_text(raw: str) -> str:
    """Strip executable script/HTML constructs and escape all HTML special characters."""
    cleaned = _SCRIPT_BLOCK_RE.sub("", raw)
    cleaned = _STANDALONE_DANGEROUS_TAG_RE.sub("", cleaned)
    cleaned = _DANGEROUS_SCHEME_RE.sub("", cleaned)
    cleaned = _EVENT_HANDLER_RE.sub("", cleaned)
    return html.escape(cleaned, quote=True)


def sanitize_plain_text(raw: str) -> str:
    """Strip executable script/HTML constructs for PDF text stream rendering."""
    cleaned = _SCRIPT_BLOCK_RE.sub("", raw)
    cleaned = _STANDALONE_DANGEROUS_TAG_RE.sub("", cleaned)
    cleaned = _DANGEROUS_SCHEME_RE.sub("", cleaned)
    cleaned = _EVENT_HANDLER_RE.sub("", cleaned)
    return " ".join(cleaned.split())


def sanitize_color(value: str, fallback: str) -> str:
    """Validate a CSS hex color, returning a safe fallback on invalid input."""
    candidate = value.strip()
    if _HEX_COLOR_RE.match(candidate):
        return candidate.upper()
    return fallback


def sanitize_url(value: str | None) -> str | None:
    """Allow only safe http(s) URLs; reject javascript:, data:, or malformed URLs."""
    if not value:
        return None
    candidate = value.strip()
    if not _SAFE_URL_RE.match(candidate):
        return None
    if _DANGEROUS_SCHEME_RE.search(candidate):
        return None
    return html.escape(candidate, quote=True)


def sanitize_font_family(value: str) -> str:
    """Sanitize CSS font-family declaration to prevent CSS injection."""
    candidate = value.strip()
    if _SAFE_FONT_RE.match(candidate):
        return candidate
    return "Inter, Helvetica, Arial, sans-serif"


class SerializedDocument(BaseModel):
    """Deterministic HTML and canonical digest output from AST serialization."""

    model_config = ConfigDict(extra="forbid")

    ast_canonical_sha256: str
    html_sha256: str
    sanitized_html: str
    plain_text_lines: list[str]
    estimated_page_count: int
    node_count: int


class DeterministicHtmlSerializer:
    """Converts a structured document AST + tenant branding into deterministic sanitized HTML."""

    def serialize(self, request: PdfExportRequest) -> SerializedDocument:
        """Serialize request AST and branding into byte-deterministic sanitized HTML."""
        node_count = self._count_nodes(request.ast)
        if node_count > MAX_AST_NODES:
            raise ValidationDomainError(f"AST node count {node_count} exceeds maximum allowed {MAX_AST_NODES}")

        canonical_payload = {
            "template_id": request.template_id,
            "title": request.title,
            "ast": [node.model_dump(mode="json") for node in request.ast],
            "branding": request.branding.model_dump(mode="json"),
            "options": request.options.model_dump(mode="json"),
        }
        ast_canonical_sha256 = canonical_sha256(canonical_payload)

        headings: list[tuple[int, str, str]] = []
        plain_lines: list[str] = [sanitize_plain_text(request.title)]
        body_parts: list[str] = []

        for idx, node in enumerate(request.ast):
            body_parts.append(self._render_node(node, f"n{idx}", headings, plain_lines))

        toc_html = self._render_toc(headings) if request.options.include_toc and headings else ""
        sanitized_html = self._wrap_document(
            request=request,
            branding=request.branding,
            toc_html=toc_html,
            body_html="".join(body_parts),
            ast_digest=ast_canonical_sha256,
        )

        html_bytes = sanitized_html.encode("utf-8")
        if len(html_bytes) > MAX_HTML_BYTES:
            raise ValidationDomainError(f"Rendered HTML size {len(html_bytes)} exceeds maximum {MAX_HTML_BYTES} bytes")

        html_sha256 = hashlib.sha256(html_bytes).hexdigest()
        estimated_page_count = max(1, (len(plain_lines) + 39) // 40)

        return SerializedDocument(
            ast_canonical_sha256=ast_canonical_sha256,
            html_sha256=html_sha256,
            sanitized_html=sanitized_html,
            plain_text_lines=plain_lines,
            estimated_page_count=estimated_page_count,
            node_count=node_count,
        )

    def _count_nodes(self, nodes: list[AstNode]) -> int:
        total = 0
        stack = list(nodes)
        while stack:
            current = stack.pop()
            total += 1
            if current.children:
                stack.extend(current.children)
        return total

    def _render_toc(self, headings: list[tuple[int, str, str]]) -> str:
        items = "".join(
            f'<li class="toc-l{level}"><a href="#{anchor}">{title}</a></li>' for level, anchor, title in headings
        )
        return f'<nav class="toc" aria-label="Table of Contents"><h2>Contents</h2><ul>{items}</ul></nav>'

    def _render_node(
        self,
        node: AstNode,
        node_path: str,
        headings: list[tuple[int, str, str]],
        plain_lines: list[str],
    ) -> str:
        kind = node.node_type.strip().lower()
        escaped_text = sanitize_text(node.text)
        plain_text = sanitize_plain_text(node.text)
        children_html = "".join(
            self._render_node(child, f"{node_path}_{i}", headings, plain_lines) for i, child in enumerate(node.children)
        )

        if kind == "heading":
            level = node.level if node.level is not None else 2
            anchor = f"sec-{node_path}"
            headings.append((level, anchor, escaped_text))
            if plain_text:
                plain_lines.append(f"{'#' * level} {plain_text}")
            return f'<h{level} id="{anchor}">{escaped_text}{children_html}</h{level}>'

        if kind == "paragraph":
            if plain_text:
                plain_lines.append(plain_text)
            return f"<p>{escaped_text}{children_html}</p>"

        if kind == "list":
            ordered = node.attributes.get("ordered", "false").lower() == "true"
            tag = "ol" if ordered else "ul"
            return f"<{tag}>{children_html}</{tag}>"

        if kind == "list_item":
            if plain_text:
                plain_lines.append(f"- {plain_text}")
            return f"<li>{escaped_text}{children_html}</li>"

        if kind == "table":
            return f'<table class="report-table"><tbody>{children_html}</tbody></table>'

        if kind == "table_row":
            return f"<tr>{children_html}</tr>"

        if kind == "table_cell":
            if plain_text:
                plain_lines.append(f"| {plain_text}")
            is_header = node.attributes.get("header", "false").lower() == "true"
            tag = "th" if is_header else "td"
            return f"<{tag}>{escaped_text}{children_html}</{tag}>"

        if kind == "code":
            if plain_text:
                plain_lines.append(plain_text)
            return f"<pre><code>{escaped_text}{children_html}</code></pre>"

        if kind == "blockquote":
            if plain_text:
                plain_lines.append(f"> {plain_text}")
            return f"<blockquote>{escaped_text}{children_html}</blockquote>"

        if kind == "callout":
            if plain_text:
                plain_lines.append(f"[Note] {plain_text}")
            return f'<aside class="callout">{escaped_text}{children_html}</aside>'

        if kind == "divider":
            plain_lines.append("---")
            return "<hr />"

        if kind == "image":
            safe_src = sanitize_url(node.attributes.get("src"))
            safe_alt = sanitize_text(node.attributes.get("alt", node.text or "image"))
            if safe_src:
                plain_lines.append(f"[Image: {sanitize_plain_text(node.attributes.get('alt', node.text or 'image'))}]")
                return f'<figure><img src="{safe_src}" alt="{safe_alt}" /></figure>'
            return f"<figure><figcaption>{safe_alt}</figcaption></figure>"

        if plain_text:
            plain_lines.append(plain_text)
        return f"<span>{escaped_text}{children_html}</span>"

    def _wrap_document(
        self,
        *,
        request: PdfExportRequest,
        branding: TenantBrandingConfig,
        toc_html: str,
        body_html: str,
        ast_digest: str,
    ) -> str:
        primary_color = sanitize_color(branding.primary_color, "#1E293B")
        accent_color = sanitize_color(branding.accent_color, "#2563EB")
        font_family = sanitize_font_family(branding.font_family)
        brand_name = sanitize_text(branding.brand_name)
        safe_title = sanitize_text(request.title)
        safe_template = sanitize_text(request.template_id)
        safe_header = sanitize_text(branding.header_text) if branding.header_text else brand_name
        safe_footer = sanitize_text(branding.footer_text)
        safe_logo = sanitize_url(branding.logo_url)
        logo_html = f'<img class="brand-logo" src="{safe_logo}" alt="{brand_name}" />' if safe_logo else ""
        watermark_html = (
            f'<div class="watermark">{sanitize_text(branding.watermark_text)}</div>' if branding.watermark_text else ""
        )
        page_num_html = '<span class="page-num">Page 1</span>' if branding.show_page_numbers else ""

        return (
            "<!DOCTYPE html>"
            '<html lang="en">'
            "<head>"
            '<meta charset="utf-8" />'
            f'<meta name="x-template-id" content="{safe_template}" />'
            f'<meta name="x-ast-sha256" content="{ast_digest}" />'
            f'<meta name="x-pdf-conformance" content="{sanitize_text(request.options.conformance.value)}" />'
            f"<title>{safe_title}</title>"
            "<style>"
            f"@page{{size:{request.options.page_size.value} {request.options.orientation.value};"
            f"margin:{request.options.margin_mm}mm;}}"
            f"body{{font-family:{font_family};color:{primary_color};margin:0;padding:0;line-height:1.5;}}"
            f"header{{border-bottom:2px solid {accent_color};padding-bottom:8px;margin-bottom:16px;}}"
            f"h1,h2,h3{{color:{primary_color};}}"
            f"a{{color:{accent_color};text-decoration:none;}}"
            f".callout{{border-left:4px solid {accent_color};padding:8px 12px;background:#F8FAFC;}}"
            ".report-table{width:100%;border-collapse:collapse;margin:12px 0;}"
            ".report-table th,.report-table td{border:1px solid #CBD5E1;padding:6px 8px;text-align:left;}"
            ".watermark{opacity:0.08;font-size:48px;text-align:center;}"
            "footer{border-top:1px solid #CBD5E1;margin-top:24px;padding-top:8px;font-size:12px;}"
            "</style>"
            "</head>"
            "<body>"
            f"{watermark_html}"
            f'<header>{logo_html}<span class="brand-header">{safe_header}</span><h1>{safe_title}</h1></header>'
            f"{toc_html}"
            f"<main>{body_html}</main>"
            f"<footer><span>{safe_footer}</span> {page_num_html}</footer>"
            "</body>"
            "</html>"
        )
