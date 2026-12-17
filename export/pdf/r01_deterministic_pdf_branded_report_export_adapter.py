"""R01 PDF/A thin adapter (contracts.pdf.render.http.v1) and SQLite fallback store."""

from __future__ import annotations

import json
import time
import uuid
import base64
import hashlib
import sqlite3
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib import (
    error as urllib_error,
    request as urllib_request,
)

from .contracts import (
    AUDIT_TABLE_NAME,
    CONTRACT_ID,
    PRIMARY_TABLE_NAME,
    AuditEventType,
    AuditTrailEntry,
    AuditVerificationResult,
    ExportJobRecord,
    PageOrientation,
    PageSize,
    PdfConformance,
    PdfExportRequest,
    RenderArtifact,
    RendererMode,
    RendererUnavailableError,
)
from .r01_deterministic_pdf_branded_report_export_schema import SerializedDocument, canonical_sha256

_GENESIS_HASH = "0" * 64

_PAGE_DIMENSIONS_PT: dict[PageSize, tuple[int, int]] = {
    PageSize.A4: (595, 842),
    PageSize.LETTER: (612, 792),
    PageSize.LEGAL: (612, 1008),
}


def _pdf_escape(text: str) -> str:
    """Escape a string for inclusion inside a PDF literal string (...)."""
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _format_pdf_date(iso_timestamp: str) -> str:
    """Convert an ISO-8601 timestamp into deterministic PDF D:YYYYMMDDHHmmSSZ format."""
    digits = "".join(ch for ch in iso_timestamp if ch.isdigit())
    padded = (digits + "20260101000000")[:14]
    return f"D:{padded}Z"


def _xmp_conformance_parts(conformance: PdfConformance) -> tuple[str, str]:
    if conformance == PdfConformance.PDFA_1B:
        return ("1", "B")
    if conformance == PdfConformance.PDFA_3B:
        return ("3", "B")
    return ("2", "B")


class DeterministicLocalPdfGenerator:
    """Generates valid, minimal, byte-deterministic PDF/A bytes for local fallback mode."""

    def generate(self, request: PdfExportRequest, serialized: SerializedDocument) -> tuple[bytes, int]:
        """Generate deterministic PDF bytes and page count with zero wall-clock entropy."""
        width, height = _PAGE_DIMENSIONS_PT[request.options.page_size]
        if request.options.orientation == PageOrientation.LANDSCAPE:
            width, height = height, width

        lines_per_page = 40
        all_lines = serialized.plain_text_lines or [request.title]
        pages_lines: list[list[str]] = [
            all_lines[i : i + lines_per_page] for i in range(0, len(all_lines), lines_per_page)
        ]
        page_count = len(pages_lines)

        pdfa_part, pdfa_conf = _xmp_conformance_parts(request.options.conformance)
        pdf_date = _format_pdf_date(request.options.deterministic_timestamp)
        header_label = request.branding.header_text or request.branding.brand_name
        footer_label = request.branding.footer_text

        xmp_xml = (
            '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            '<rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/">'
            f"<pdfaid:part>{pdfa_part}</pdfaid:part>"
            f"<pdfaid:conformance>{pdfa_conf}</pdfaid:conformance>"
            "</rdf:Description>"
            "</rdf:RDF>"
            "</x:xmpmeta>"
            '<?xpacket end="w"?>'
        ).encode()

        # Object ID layout:
        # 1: Catalog
        # 2: Pages
        # 3: Font (Helvetica)
        # 4: Info
        # 5: XMP Metadata
        # 6 + 2*i: Page i
        # 7 + 2*i: Content stream for Page i
        page_obj_ids = [6 + 2 * i for i in range(page_count)]
        kids_ref = " ".join(f"{pid} 0 R" for pid in page_obj_ids)

        objects: dict[int, bytes] = {
            1: b"<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R >>",
            2: f"<< /Type /Pages /Kids [{kids_ref}] /Count {page_count} >>".encode("ascii"),
            3: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            4: (
                f"<< /Title ({_pdf_escape(request.title)}) "
                f"/Author ({_pdf_escape(request.branding.brand_name)}) "
                f"/Producer (StrataIQ R01 Deterministic PDF/A Fallback) "
                f"/Subject ({_pdf_escape(serialized.ast_canonical_sha256)}) "
                f"/CreationDate ({pdf_date}) /ModDate ({pdf_date}) >>"
            ).encode("latin-1"),
            5: (
                f"<< /Type /Metadata /Subtype /XML /Length {len(xmp_xml)} >>\nstream\n".encode("ascii")
                + xmp_xml
                + b"\nendstream"
            ),
        }

        margin_pt = int(request.options.margin_mm * 2.83465)
        for idx, page_lines in enumerate(pages_lines):
            page_id = 6 + 2 * idx
            content_id = 7 + 2 * idx
            stream_cmds: list[str] = [
                "BT",
                "/F1 10 Tf",
                f"{margin_pt} {height - margin_pt} Td",
                f"({_pdf_escape(header_label)} | {_pdf_escape(request.template_id)}) Tj",
                "0 -20 Td",
                "/F1 11 Tf",
            ]
            for line in page_lines:
                truncated = line[:110]
                stream_cmds.append(f"({_pdf_escape(truncated)}) Tj")
                stream_cmds.append("0 -15 Td")

            footer_text = footer_label
            if request.branding.show_page_numbers:
                footer_text = f"{footer_label} | Page {idx + 1} of {page_count}"
            stream_cmds.append("ET")
            stream_cmds.append("BT")
            stream_cmds.append("/F1 9 Tf")
            stream_cmds.append(f"{margin_pt} {margin_pt} Td")
            stream_cmds.append(f"({_pdf_escape(footer_text)}) Tj")
            stream_cmds.append("ET")

            stream_bytes = "\n".join(stream_cmds).encode("latin-1")
            objects[page_id] = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] "
                f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
            objects[content_id] = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream"
            )

        out = bytearray()
        out.extend(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: dict[int, int] = {}
        total_objs = max(objects)
        for obj_id in range(1, total_objs + 1):
            offsets[obj_id] = len(out)
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(objects[obj_id])
            out.extend(b"\nendobj\n")

        xref_offset = len(out)
        out.extend(f"xref\n0 {total_objs + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for obj_id in range(1, total_objs + 1):
            out.extend(f"{offsets[obj_id]:010d} 00000 n \n".encode("ascii"))

        doc_id_hex = serialized.html_sha256[:32]
        out.extend(
            (
                f"trailer\n<< /Size {total_objs + 1} /Root 1 0 R /Info 4 0 R "
                f"/ID [<{doc_id_hex}><{doc_id_hex}>] >>\n"
                f"startxref\n{xref_offset}\n%%EOF\n"
            ).encode("ascii")
        )
        return (bytes(out), page_count)


class R01PdfRendererAdapter:
    """Thin adapter for contracts.pdf.render.http.v1 with deterministic local PDF/A fallback."""

    def __init__(
        self,
        *,
        r01_endpoint_url: str | None = None,
        http_transport: Callable[[dict[str, Any]], bytes] | None = None,
        allow_fallback: bool = True,
        timeout_seconds: float = 0.75,
    ) -> None:
        self._r01_endpoint_url = r01_endpoint_url
        self._http_transport = http_transport
        self._allow_fallback = allow_fallback
        self._timeout_seconds = timeout_seconds
        self._local_generator = DeterministicLocalPdfGenerator()

    @property
    def configured_mode(self) -> RendererMode:
        """Return whether a remote R01 renderer is configured."""
        if self._http_transport is not None or self._r01_endpoint_url:
            return RendererMode.REMOTE_R01
        return RendererMode.LOCAL_FALLBACK

    def _call_remote_r01(self, payload: dict[str, Any]) -> bytes:
        if self._http_transport is not None:
            return self._http_transport(payload)
        if not self._r01_endpoint_url:
            raise RendererUnavailableError("No R01 renderer endpoint configured")

        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        req = urllib_request.Request(
            self._r01_endpoint_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/pdf",
                "X-Contract-Id": CONTRACT_ID,
            },
            method="POST",
        )
        try:
            with urllib_request.urlopen(req, timeout=self._timeout_seconds) as resp:
                return bytes(resp.read())
        except (urllib_error.URLError, TimeoutError, OSError) as exc:
            raise RendererUnavailableError(f"R01 remote renderer failed: {exc}") from exc

    def render(self, request: PdfExportRequest, serialized: SerializedDocument) -> RenderArtifact:
        """Render sanitized HTML to deterministic PDF/A bytes via R01 or local fallback."""
        start_ns = time.perf_counter_ns()
        renderer_mode = RendererMode.LOCAL_FALLBACK
        pdf_bytes: bytes | None = None
        page_count = serialized.estimated_page_count

        if self._http_transport is not None or self._r01_endpoint_url:
            remote_payload: dict[str, Any] = {
                "contract_id": CONTRACT_ID,
                "html": serialized.sanitized_html,
                "html_sha256": serialized.html_sha256,
                "ast_canonical_sha256": serialized.ast_canonical_sha256,
                "options": request.options.model_dump(mode="json"),
            }
            try:
                candidate = self._call_remote_r01(remote_payload)
                if not candidate.startswith(b"%PDF-"):
                    raise RendererUnavailableError("R01 remote renderer returned non-PDF payload")
                pdf_bytes = candidate
                renderer_mode = RendererMode.REMOTE_R01
            except Exception as exc:
                if not self._allow_fallback:
                    if isinstance(exc, RendererUnavailableError):
                        raise
                    raise RendererUnavailableError(f"R01 remote renderer failed: {exc}") from exc
                pdf_bytes = None

        if pdf_bytes is None:
            if not self._allow_fallback:
                raise RendererUnavailableError("R01 renderer unavailable and local fallback is disabled")
            pdf_bytes, page_count = self._local_generator.generate(request, serialized)
            renderer_mode = RendererMode.LOCAL_FALLBACK

        duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
        pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
        pdf_base64 = base64.b64encode(pdf_bytes).decode("ascii")

        return RenderArtifact(
            pdf_sha256=pdf_sha256,
            html_sha256=serialized.html_sha256,
            ast_canonical_sha256=serialized.ast_canonical_sha256,
            pdf_size_bytes=len(pdf_bytes),
            page_count=page_count,
            conformance=request.options.conformance,
            renderer_mode=renderer_mode,
            sanitized_html=serialized.sanitized_html,
            pdf_base64=pdf_base64,
            render_duration_ms=duration_ms,
        )


def compute_audit_entry_hash(
    *,
    event_id: str,
    tenant_id: str,
    actor_id: str,
    job_id: str,
    event_type: str,
    timestamp: str,
    payload_hash: str,
    prev_hash: str,
    details: dict[str, Any],
) -> str:
    """Compute the deterministic SHA-256 hash linking an audit record to prev_hash."""
    return canonical_sha256(
        {
            "event_id": event_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "job_id": job_id,
            "event_type": event_type,
            "timestamp": timestamp,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
            "details": details,
        }
    )


class SQLiteFallbackStateStore:
    """Thread-safe SQLite state store for export jobs and tamper-evident audit trails."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {PRIMARY_TABLE_NAME} (
                    job_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    template_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    idempotency_key TEXT,
                    request_fingerprint TEXT NOT NULL,
                    pdf_sha256 TEXT NOT NULL,
                    html_sha256 TEXT NOT NULL,
                    ast_canonical_sha256 TEXT NOT NULL,
                    pdf_size_bytes INTEGER NOT NULL,
                    page_count INTEGER NOT NULL,
                    conformance TEXT NOT NULL,
                    renderer_mode TEXT NOT NULL,
                    render_duration_ms REAL NOT NULL,
                    sla_met INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    completed_at TEXT,
                    error_message TEXT,
                    sanitized_html TEXT NOT NULL,
                    pdf_base64 TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                f"""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_{PRIMARY_TABLE_NAME}_tenant_idem
                ON {PRIMARY_TABLE_NAME} (tenant_id, idempotency_key)
                WHERE idempotency_key IS NOT NULL
                """
            )
            self._conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {AUDIT_TABLE_NAME} (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    details_json TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def _row_to_job(self, row: sqlite3.Row) -> ExportJobRecord:
        payload: dict[str, Any] = {
            "job_id": row["job_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "document_id": row["document_id"],
            "title": row["title"],
            "template_id": row["template_id"],
            "status": row["status"],
            "idempotency_key": row["idempotency_key"],
            "request_fingerprint": row["request_fingerprint"],
            "pdf_sha256": row["pdf_sha256"],
            "html_sha256": row["html_sha256"],
            "ast_canonical_sha256": row["ast_canonical_sha256"],
            "pdf_size_bytes": row["pdf_size_bytes"],
            "page_count": row["page_count"],
            "conformance": row["conformance"],
            "renderer_mode": row["renderer_mode"],
            "render_duration_ms": row["render_duration_ms"],
            "sla_met": bool(row["sla_met"]),
            "created_at": row["created_at"],
            "completed_at": row["completed_at"],
            "error_message": row["error_message"],
            "sanitized_html": row["sanitized_html"],
            "pdf_base64": row["pdf_base64"],
            "metadata": json.loads(row["metadata_json"]),
        }
        return ExportJobRecord.model_validate(payload)

    def _row_to_audit(self, row: sqlite3.Row) -> AuditTrailEntry:
        payload: dict[str, Any] = {
            "seq": row["seq"],
            "event_id": row["event_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "job_id": row["job_id"],
            "event_type": row["event_type"],
            "timestamp": row["timestamp"],
            "payload_hash": row["payload_hash"],
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
            "details": json.loads(row["details_json"]),
        }
        return AuditTrailEntry.model_validate(payload)

    def save_job(self, job: ExportJobRecord) -> None:
        """Persist or replace an ExportJobRecord in open_notion_document_export_jobs_f24."""
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO {PRIMARY_TABLE_NAME} (
                    job_id, tenant_id, actor_id, document_id, title, template_id,
                    status, idempotency_key, request_fingerprint, pdf_sha256,
                    html_sha256, ast_canonical_sha256, pdf_size_bytes, page_count,
                    conformance, renderer_mode, render_duration_ms, sla_met,
                    created_at, completed_at, error_message, sanitized_html,
                    pdf_base64, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.job_id,
                    job.tenant_id,
                    job.actor_id,
                    job.document_id,
                    job.title,
                    job.template_id,
                    job.status.value,
                    job.idempotency_key,
                    job.request_fingerprint,
                    job.pdf_sha256,
                    job.html_sha256,
                    job.ast_canonical_sha256,
                    job.pdf_size_bytes,
                    job.page_count,
                    job.conformance.value,
                    job.renderer_mode.value,
                    job.render_duration_ms,
                    1 if job.sla_met else 0,
                    job.created_at,
                    job.completed_at,
                    job.error_message,
                    job.sanitized_html,
                    job.pdf_base64,
                    json.dumps(job.metadata, sort_keys=True),
                ),
            )
            self._conn.commit()

    def get_job(self, job_id: str) -> ExportJobRecord | None:
        """Fetch an export job by ID (caller enforces tenant isolation)."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {PRIMARY_TABLE_NAME} WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            return self._row_to_job(row) if row is not None else None

    def get_job_by_idempotency_key(self, tenant_id: str, idempotency_key: str) -> ExportJobRecord | None:
        """Fetch an existing export job for a tenant and idempotency key."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM {PRIMARY_TABLE_NAME} WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            return self._row_to_job(row) if row is not None else None

    def list_jobs(self, tenant_id: str, *, limit: int = 50, offset: int = 0) -> list[ExportJobRecord]:
        """List export jobs scoped strictly to a single tenant."""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM {PRIMARY_TABLE_NAME}
                WHERE tenant_id = ?
                ORDER BY created_at DESC, job_id DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
            return [self._row_to_job(row) for row in rows]

    def append_audit_entry(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        job_id: str,
        event_type: AuditEventType,
        payload_hash: str,
        details: dict[str, Any] | None = None,
    ) -> AuditTrailEntry:
        """Append a SHA-256 hash-chained audit entry for a tenant."""
        resolved_details = details if details is not None else {}
        event_id = f"aud-{uuid.uuid4().hex}"
        timestamp = datetime.now(UTC).isoformat()

        with self._lock:
            last_row = self._conn.execute(
                f"SELECT entry_hash FROM {AUDIT_TABLE_NAME} WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row is not None else _GENESIS_HASH

            entry_hash = compute_audit_entry_hash(
                event_id=event_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                job_id=job_id,
                event_type=event_type.value,
                timestamp=timestamp,
                payload_hash=payload_hash,
                prev_hash=prev_hash,
                details=resolved_details,
            )

            cursor = self._conn.execute(
                f"""
                INSERT INTO {AUDIT_TABLE_NAME} (
                    event_id, tenant_id, actor_id, job_id, event_type,
                    timestamp, payload_hash, prev_hash, entry_hash, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    tenant_id,
                    actor_id,
                    job_id,
                    event_type.value,
                    timestamp,
                    payload_hash,
                    prev_hash,
                    entry_hash,
                    json.dumps(resolved_details, sort_keys=True),
                ),
            )
            self._conn.commit()
            seq = int(cursor.lastrowid) if cursor.lastrowid is not None else 0

        return AuditTrailEntry(
            seq=seq,
            event_id=event_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            job_id=job_id,
            event_type=event_type,
            timestamp=timestamp,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            details=resolved_details,
        )

    def list_audit_entries(self, tenant_id: str) -> list[AuditTrailEntry]:
        """Return all audit entries for a tenant in ascending sequence order."""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {AUDIT_TABLE_NAME} WHERE tenant_id = ? ORDER BY seq ASC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_audit(row) for row in rows]

    def verify_audit_chain(self, tenant_id: str) -> AuditVerificationResult:
        """Verify cryptographic hash-chain integrity for a tenant's audit trail."""
        entries = self.list_audit_entries(tenant_id)
        expected_prev = _GENESIS_HASH
        verified = 0

        for entry in entries:
            if entry.prev_hash != expected_prev:
                return AuditVerificationResult(
                    tenant_id=tenant_id,
                    valid=False,
                    total_entries=len(entries),
                    verified_entries=verified,
                    broken_at_seq=entry.seq,
                    reason=f"prev_hash mismatch at seq {entry.seq}",
                )
            recomputed = compute_audit_entry_hash(
                event_id=entry.event_id,
                tenant_id=entry.tenant_id,
                actor_id=entry.actor_id,
                job_id=entry.job_id,
                event_type=entry.event_type.value,
                timestamp=entry.timestamp,
                payload_hash=entry.payload_hash,
                prev_hash=entry.prev_hash,
                details=entry.details,
            )
            if recomputed != entry.entry_hash:
                return AuditVerificationResult(
                    tenant_id=tenant_id,
                    valid=False,
                    total_entries=len(entries),
                    verified_entries=verified,
                    broken_at_seq=entry.seq,
                    reason=f"entry_hash tamper detected at seq {entry.seq}",
                )
            expected_prev = entry.entry_hash
            verified += 1

        return AuditVerificationResult(
            tenant_id=tenant_id,
            valid=True,
            total_entries=len(entries),
            verified_entries=verified,
        )

    def execute_raw_sql(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        """Execute a raw SQL statement (used for controlled maintenance or tamper tests)."""
        with self._lock:
            self._conn.execute(sql, params)
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()
