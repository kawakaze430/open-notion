from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from ..auth import HmacBearerAuthenticator
from ..contracts import CipherAlgorithm, KeyWrapAlgorithm
from ..r08_zero_knowledge_e2ee_sensitive_vault_mode_adapter import SQLiteFallbackStateStore, ZanzibarRebacThinAdapter
from ..r08_zero_knowledge_e2ee_sensitive_vault_mode_schema import RebacRelationshipTuple
from ..r08_zero_knowledge_e2ee_sensitive_vault_mode_service import ZeroKnowledgeVaultService


def build_valid_seal_payload(
    *,
    tenant_id: str = "tenant-alpha",
    vault_id: str = "vault-prod-01",
    resource_id: str = "doc-secret-01",
    cipher_algorithm: CipherAlgorithm = CipherAlgorithm.AES_256_GCM,
    key_version: int = 1,
) -> dict[str, Any]:
    """Generate a high-entropy client-encrypted zero-knowledge envelope payload."""
    iv_len = 24 if cipher_algorithm == CipherAlgorithm.XCHACHA20_POLY1305 else 12
    ciphertext_raw = secrets.token_bytes(64)
    iv_raw = secrets.token_bytes(iv_len)
    wrapped_dek_raw = secrets.token_bytes(48)
    kdf_salt_raw = secrets.token_bytes(16)
    aad_sha256 = hashlib.sha256(f"{tenant_id}:{vault_id}:{resource_id}".encode()).hexdigest()
    ciphertext_sha256 = hashlib.sha256(ciphertext_raw).hexdigest()

    return {
        "tenant_id": tenant_id,
        "vault_id": vault_id,
        "resource_id": resource_id,
        "cipher_algorithm": cipher_algorithm.value,
        "ciphertext_b64": base64.b64encode(ciphertext_raw).decode("ascii"),
        "iv_nonce_b64": base64.b64encode(iv_raw).decode("ascii"),
        "aad_sha256": aad_sha256,
        "ciphertext_sha256": ciphertext_sha256,
        "wrapped_dek": {
            "key_id": f"kek-{tenant_id}-primary",
            "key_version": key_version,
            "wrap_algorithm": KeyWrapAlgorithm.X25519_HKDF_SHA256.value,
            "wrapped_dek_b64": base64.b64encode(wrapped_dek_raw).decode("ascii"),
            "kdf_salt_b64": base64.b64encode(kdf_salt_raw).decode("ascii"),
        },
        "client_side_encrypted": True,
        "server_key_custody": False,
        "classification_tag": "sensitive_e2ee",
        "metadata_labels": {"env": "prod", "region": "us-east-1"},
    }


@pytest.fixture
def authenticator() -> HmacBearerAuthenticator:
    return HmacBearerAuthenticator(secret_key="test-r07-f18-hmac-signing-secret")


@pytest.fixture
def rebac_adapter() -> ZanzibarRebacThinAdapter:
    adapter = ZanzibarRebacThinAdapter(cache_ttl_seconds=30.0, max_cache_entries=1024)
    # Tenant Alpha grants
    adapter.write_tuple(
        RebacRelationshipTuple(
            tenant_id="tenant-alpha",
            subject_id="user:alice",
            relation="owner",
            object_type="e2ee_vault",
            object_id="vault-prod-01",
        )
    )
    adapter.write_tuple(
        RebacRelationshipTuple(
            tenant_id="tenant-alpha",
            subject_id="user:alice",
            relation="owner",
            object_type="e2ee_vault",
            object_id="*",
        )
    )
    adapter.write_tuple(
        RebacRelationshipTuple(
            tenant_id="tenant-alpha",
            subject_id="user:bob",
            relation="viewer",
            object_type="e2ee_vault",
            object_id="vault-prod-01",
        )
    )
    adapter.write_tuple(
        RebacRelationshipTuple(
            tenant_id="tenant-alpha",
            subject_id="user:carol",
            relation="member",
            object_type="group",
            object_id="secops",
        )
    )
    adapter.write_tuple(
        RebacRelationshipTuple(
            tenant_id="tenant-alpha",
            subject_id="group:secops",
            relation="editor",
            object_type="e2ee_vault",
            object_id="vault-prod-01",
        )
    )
    # Tenant Beta grants
    adapter.write_tuple(
        RebacRelationshipTuple(
            tenant_id="tenant-beta",
            subject_id="user:mallory",
            relation="owner",
            object_type="e2ee_vault",
            object_id="*",
        )
    )
    return adapter


@pytest.fixture
def sqlite_store(tmp_path: Path) -> Iterator[SQLiteFallbackStateStore]:
    db_file = tmp_path / "r07_f18_vault_test.sqlite3"
    store = SQLiteFallbackStateStore(str(db_file))
    yield store
    store.close()


@pytest.fixture
def vault_service(
    authenticator: HmacBearerAuthenticator,
    rebac_adapter: ZanzibarRebacThinAdapter,
    sqlite_store: SQLiteFallbackStateStore,
) -> ZeroKnowledgeVaultService:
    return ZeroKnowledgeVaultService(
        authenticator=authenticator,
        rebac_adapter=rebac_adapter,
        state_store=sqlite_store,
    )


@pytest.fixture
def alpha_admin_token(authenticator: HmacBearerAuthenticator) -> str:
    return authenticator.issue_token(
        subject_id="user:alice",
        tenant_id="tenant-alpha",
        roles=("vault_admin",),
    )


@pytest.fixture
def alpha_reader_token(authenticator: HmacBearerAuthenticator) -> str:
    return authenticator.issue_token(
        subject_id="user:bob",
        tenant_id="tenant-alpha",
        roles=("vault_reader",),
    )


@pytest.fixture
def alpha_group_editor_token(authenticator: HmacBearerAuthenticator) -> str:
    return authenticator.issue_token(
        subject_id="user:carol",
        tenant_id="tenant-alpha",
        roles=("vault_writer",),
    )


@pytest.fixture
def beta_attacker_token(authenticator: HmacBearerAuthenticator) -> str:
    return authenticator.issue_token(
        subject_id="user:mallory",
        tenant_id="tenant-beta",
        roles=("vault_admin",),
    )
