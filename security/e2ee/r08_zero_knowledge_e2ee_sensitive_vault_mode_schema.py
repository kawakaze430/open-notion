from __future__ import annotations

import re
import math
import base64
import hashlib
import binascii
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .contracts import (
    AUDIT_LEDGER_TABLE,
    AuditAction,
    CipherAlgorithm,
    KeyWrapAlgorithm,
    VaultEntryStatus,
    ZeroKnowledgeViolationError,
)

_HEX_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

FORBIDDEN_PLAINTEXT_KEYS: frozenset[str] = frozenset(
    {
        "plaintext",
        "plain_text",
        "secret",
        "raw_secret",
        "password",
        "passphrase",
        "private_key",
        "raw_dek",
        "unencrypted_dek",
        "decrypted_payload",
        "raw_payload",
        "master_key",
        "seed_phrase",
        "mnemonic",
        "cleartext",
        "unencrypted_data",
    }
)

_PLAINTEXT_MARKERS: tuple[bytes, ...] = (
    b"-----BEGIN",
    b"password=",
    b"secret=",
    b"plaintext",
    b"raw_secret",
    b"sk_live_",
    b"AKIA",
    b'{"',
)

_IV_LENGTH_BY_CIPHER: dict[CipherAlgorithm, int] = {
    CipherAlgorithm.AES_256_GCM: 12,
    CipherAlgorithm.AES_256_GCM_SIV: 12,
    CipherAlgorithm.XCHACHA20_POLY1305: 24,
}


def _shannon_entropy(raw: bytes) -> float:
    if not raw:
        return 0.0
    counts: dict[int, int] = {}
    for byte in raw:
        counts[byte] = counts.get(byte, 0) + 1
    length = len(raw)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def _decode_strict_base64(value: str, field_name: str, *, min_bytes: int, max_bytes: int) -> bytes:
    stripped = value.strip()
    if not stripped:
        raise ZeroKnowledgeViolationError(f"{field_name} must be non-empty base64")
    if stripped.startswith(("{", "[", '"', "-----BEGIN")):
        raise ZeroKnowledgeViolationError(f"{field_name} appears to contain unencrypted plaintext")
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ZeroKnowledgeViolationError(f"{field_name} must be valid base64-encoded binary data") from exc
    if len(decoded) < min_bytes or len(decoded) > max_bytes:
        raise ZeroKnowledgeViolationError(
            f"{field_name} decoded length {len(decoded)} bytes is outside allowed range [{min_bytes}, {max_bytes}]"
        )
    return decoded


def _assert_not_plaintext_bytes(raw: bytes, field_name: str) -> None:
    lowered = raw.lower()
    for marker in _PLAINTEXT_MARKERS:
        if marker.lower() in lowered:
            raise ZeroKnowledgeViolationError(f"{field_name} rejected: detected unencrypted plaintext signature")
    printable_count = sum(1 for b in raw if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
    printable_ratio = printable_count / len(raw)
    if len(raw) >= 16 and printable_ratio >= 0.95:
        entropy = _shannon_entropy(raw)
        if entropy < 4.3 or b" " in raw or b":" in raw or b"=" in raw:
            raise ZeroKnowledgeViolationError(
                f"{field_name} rejected: payload resembles printable plaintext rather than high-entropy ciphertext"
            )


def _reject_forbidden_keys(raw_input: Any) -> None:
    if isinstance(raw_input, dict):
        for key, value in raw_input.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_PLAINTEXT_KEYS:
                raise ZeroKnowledgeViolationError(
                    f"Zero-knowledge violation: forbidden plaintext field '{key}' is not accepted"
                )
            if isinstance(value, dict):
                _reject_forbidden_keys(value)


class WrappedDekMetadata(BaseModel):
    """Client-side wrapped DEK descriptor; server never possesses raw key material."""

    model_config = ConfigDict(extra="forbid")

    key_id: str = Field(min_length=1, max_length=128)
    key_version: int = Field(ge=1)
    wrap_algorithm: KeyWrapAlgorithm
    wrapped_dek_b64: str = Field(min_length=1, max_length=4096)
    kdf_salt_b64: str | None = Field(default=None, max_length=512)
    ephemeral_public_key_b64: str | None = Field(default=None, max_length=1024)

    @model_validator(mode="before")
    @classmethod
    def _block_plaintext_fields(cls, data: Any) -> Any:
        _reject_forbidden_keys(data)
        return data

    @field_validator("wrapped_dek_b64")
    @classmethod
    def _validate_wrapped_dek(cls, value: str) -> str:
        decoded = _decode_strict_base64(value, "wrapped_dek_b64", min_bytes=32, max_bytes=2048)
        _assert_not_plaintext_bytes(decoded, "wrapped_dek_b64")
        return value.strip()

    @field_validator("kdf_salt_b64")
    @classmethod
    def _validate_kdf_salt(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _decode_strict_base64(value, "kdf_salt_b64", min_bytes=16, max_bytes=128)
        return value.strip()

    @field_validator("ephemeral_public_key_b64")
    @classmethod
    def _validate_ephemeral_pub(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _decode_strict_base64(value, "ephemeral_public_key_b64", min_bytes=32, max_bytes=512)
        return value.strip()


class VaultSealRequest(BaseModel):
    """Client-encrypted E2EE vault envelope submission (ciphertext-only)."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    vault_id: str = Field(min_length=1, max_length=128)
    resource_id: str = Field(min_length=1, max_length=128)
    cipher_algorithm: CipherAlgorithm = CipherAlgorithm.AES_256_GCM
    ciphertext_b64: str = Field(min_length=1, max_length=1_048_576)
    iv_nonce_b64: str = Field(min_length=1, max_length=128)
    aad_sha256: str = Field(min_length=64, max_length=64)
    ciphertext_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    wrapped_dek: WrappedDekMetadata
    client_side_encrypted: bool = True
    server_key_custody: bool = False
    classification_tag: str = Field(default="sensitive_e2ee", min_length=1, max_length=64)
    metadata_labels: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _block_plaintext_fields(cls, data: Any) -> Any:
        _reject_forbidden_keys(data)
        return data

    @field_validator("aad_sha256")
    @classmethod
    def _validate_aad_sha256(cls, value: str) -> str:
        if not _HEX_SHA256_RE.match(value):
            raise ZeroKnowledgeViolationError("aad_sha256 must be a 64-character hex SHA-256 digest")
        return value.lower()

    @field_validator("ciphertext_sha256")
    @classmethod
    def _validate_ciphertext_sha256_format(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _HEX_SHA256_RE.match(value):
            raise ZeroKnowledgeViolationError("ciphertext_sha256 must be a 64-character hex SHA-256 digest")
        return value.lower()

    @field_validator("metadata_labels")
    @classmethod
    def _validate_labels(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 16:
            raise ZeroKnowledgeViolationError("metadata_labels cannot exceed 16 entries")
        for key, val in value.items():
            if key.lower() in FORBIDDEN_PLAINTEXT_KEYS:
                raise ZeroKnowledgeViolationError(f"Zero-knowledge violation: forbidden plaintext label '{key}'")
            if len(key) > 64 or len(val) > 128:
                raise ZeroKnowledgeViolationError("metadata_labels key/value exceeds maximum length")
        return value

    @model_validator(mode="after")
    def _enforce_zero_knowledge_invariants(self) -> VaultSealRequest:
        if not self.client_side_encrypted:
            raise ZeroKnowledgeViolationError("Zero-knowledge vault requires client_side_encrypted=True")
        if self.server_key_custody:
            raise ZeroKnowledgeViolationError("Zero-knowledge vault forbids server_key_custody=True")

        ciphertext_bytes = _decode_strict_base64(self.ciphertext_b64, "ciphertext_b64", min_bytes=16, max_bytes=786_432)
        _assert_not_plaintext_bytes(ciphertext_bytes, "ciphertext_b64")

        expected_iv_len = _IV_LENGTH_BY_CIPHER[self.cipher_algorithm]
        iv_bytes = _decode_strict_base64(
            self.iv_nonce_b64, "iv_nonce_b64", min_bytes=expected_iv_len, max_bytes=expected_iv_len
        )
        if len(iv_bytes) != expected_iv_len:
            raise ZeroKnowledgeViolationError(
                f"{self.cipher_algorithm.value} requires a {expected_iv_len}-byte IV/nonce"
            )

        computed_digest = hashlib.sha256(ciphertext_bytes).hexdigest()
        if self.ciphertext_sha256 is not None and self.ciphertext_sha256 != computed_digest:
            raise ZeroKnowledgeViolationError("ciphertext_sha256 does not match decoded ciphertext digest")
        return self


class VaultRotateKeyRequest(BaseModel):
    """Client-side DEK re-wrapping / ciphertext rotation request."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    wrapped_dek: WrappedDekMetadata
    new_ciphertext_b64: str | None = Field(default=None, max_length=1_048_576)
    new_iv_nonce_b64: str | None = Field(default=None, max_length=128)
    new_aad_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    rotation_reason: str = Field(default="scheduled_client_rekey", min_length=1, max_length=128)

    @model_validator(mode="before")
    @classmethod
    def _block_plaintext_fields(cls, data: Any) -> Any:
        _reject_forbidden_keys(data)
        return data

    @model_validator(mode="after")
    def _validate_optional_reencryption(self) -> VaultRotateKeyRequest:
        if self.new_ciphertext_b64 is not None:
            if self.new_iv_nonce_b64 is None:
                raise ZeroKnowledgeViolationError("new_iv_nonce_b64 is required when rotating ciphertext")
            ct_bytes = _decode_strict_base64(
                self.new_ciphertext_b64, "new_ciphertext_b64", min_bytes=16, max_bytes=786_432
            )
            _assert_not_plaintext_bytes(ct_bytes, "new_ciphertext_b64")
            _decode_strict_base64(self.new_iv_nonce_b64, "new_iv_nonce_b64", min_bytes=12, max_bytes=24)
        if self.new_aad_sha256 is not None and not _HEX_SHA256_RE.match(self.new_aad_sha256):
            raise ZeroKnowledgeViolationError("new_aad_sha256 must be a 64-character hex SHA-256 digest")
        return self


class VaultEnvelopeRecord(BaseModel):
    """Persisted zero-knowledge vault envelope (ciphertext + wrapped DEK metadata only)."""

    model_config = ConfigDict(extra="forbid")

    entry_id: str
    tenant_id: str
    vault_id: str
    resource_id: str
    status: VaultEntryStatus
    cipher_algorithm: CipherAlgorithm
    ciphertext_b64: str
    iv_nonce_b64: str
    aad_sha256: str
    ciphertext_sha256: str
    wrapped_dek: WrappedDekMetadata
    zero_knowledge_verified: bool = True
    server_key_custody: bool = False
    classification_tag: str
    metadata_labels: dict[str, str]
    created_by: str
    created_at: str
    updated_at: str
    idempotency_key: str | None = None
    audit_chain_hash: str
    replayed: bool = False


class AuditLedgerEntry(BaseModel):
    """Single tamper-evident SHA-256 hash-chained row in open_notion_security_audit_ledger_f18."""

    model_config = ConfigDict(extra="forbid")

    seq_id: int
    event_id: str
    tenant_id: str
    vault_id: str
    entry_id: str | None = None
    actor_id: str
    action: AuditAction
    decision: str
    details_json: str
    created_at: str
    prev_hash: str
    entry_hash: str


class AuditVerificationReport(BaseModel):
    """Result of verifying the SHA-256 hash chain for a tenant's audit ledger."""

    model_config = ConfigDict(extra="forbid")

    table_name: str = AUDIT_LEDGER_TABLE
    tenant_id: str
    total_entries: int = Field(ge=0)
    valid: bool
    first_corrupted_seq_id: int | None = None
    failure_reason: str | None = None
    head_hash: str
    verified_at: str


class RebacRelationshipTuple(BaseModel):
    """Zanzibar relationship tuple for contracts.auth.rebac.grpc.v1."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=128)
    relation: str = Field(min_length=1, max_length=64)
    object_type: str = Field(default="e2ee_vault", min_length=1, max_length=64)
    object_id: str = Field(min_length=1, max_length=128)
