import uuid

import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name="OpenNotionApiKey",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("tenant_id", models.CharField(db_index=True, max_length=128)),
                ("actor_id", models.CharField(max_length=128)),
                ("name", models.CharField(max_length=255)),
                ("key_prefix", models.CharField(max_length=16)),
                (
                    "lookup_hash",
                    models.CharField(db_index=True, max_length=64, unique=True),
                ),
                ("roles", models.JSONField(default=list)),
                ("permissions", models.JSONField(default=list)),
                ("is_active", models.BooleanField(default=True)),
                ("expires_at", models.DateTimeField(blank=True, null=True)),
                ("last_used_at", models.DateTimeField(blank=True, null=True)),
                ("version", models.PositiveIntegerField(default=1)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "db_table": "open_notion_api_keys",
                "indexes": [
                    models.Index(
                        fields=["tenant_id", "is_active"],
                        name="idx_on_apikey_tenant_active",
                    ),
                    models.Index(
                        fields=["tenant_id", "actor_id"],
                        name="idx_on_apikey_tenant_actor",
                    ),
                ],
            },
        ),
        migrations.CreateModel(
            name="OpenNotionCircuitBreakerState",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("tenant_id", models.CharField(max_length=128)),
                ("service_key", models.CharField(max_length=128)),
                ("failure_timestamps", models.JSONField(default=list)),
                ("state", models.CharField(default="closed", max_length=16)),
                ("opened_until_epoch", models.FloatField(blank=True, null=True)),
                ("version", models.PositiveIntegerField(default=1)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "db_table": "open_notion_circuit_breakers",
                "constraints": [
                    models.UniqueConstraint(
                        fields=("tenant_id", "service_key"),
                        name="uq_on_cb_tenant_service",
                    )
                ],
            },
        ),
        migrations.CreateModel(
            name="OpenNotionIdempotencyRecord",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("tenant_id", models.CharField(max_length=128)),
                ("actor_id", models.CharField(max_length=128)),
                ("route_key", models.CharField(max_length=255)),
                ("idempotency_key", models.CharField(max_length=255)),
                ("request_sha256", models.CharField(max_length=64)),
                ("status_code", models.PositiveSmallIntegerField()),
                ("response_body", models.JSONField(default=dict)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
            ],
            options={
                "db_table": "open_notion_idempotency_records",
                "indexes": [
                    models.Index(
                        fields=["tenant_id", "created_at"],
                        name="idx_on_idem_tenant_created",
                    )
                ],
                "constraints": [
                    models.UniqueConstraint(
                        fields=(
                            "tenant_id",
                            "actor_id",
                            "route_key",
                            "idempotency_key",
                        ),
                        name="uq_on_idem_tenant_route_key",
                    )
                ],
            },
        ),
        migrations.CreateModel(
            name="OpenNotionRateLimitBucket",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("tenant_id", models.CharField(max_length=128)),
                ("bucket_key", models.CharField(max_length=128)),
                ("tokens", models.FloatField(default=60.0)),
                ("capacity", models.FloatField(default=60.0)),
                ("refill_per_sec", models.FloatField(default=1.0)),
                ("last_refill_epoch", models.FloatField()),
                ("version", models.PositiveIntegerField(default=1)),
            ],
            options={
                "db_table": "open_notion_rate_limit_buckets",
                "constraints": [
                    models.UniqueConstraint(
                        fields=("tenant_id", "bucket_key"),
                        name="uq_on_rl_tenant_bucket",
                    )
                ],
            },
        ),
        migrations.CreateModel(
            name="OpenNotionTenantMembership",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("tenant_id", models.CharField(db_index=True, max_length=128)),
                ("actor_id", models.CharField(max_length=128)),
                ("roles", models.JSONField(default=list)),
                ("permissions", models.JSONField(default=list)),
                ("is_active", models.BooleanField(default=True)),
                ("version", models.PositiveIntegerField(default=1)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "db_table": "open_notion_tenant_memberships",
                "indexes": [
                    models.Index(
                        fields=["actor_id", "is_active"],
                        name="idx_on_member_actor_active",
                    )
                ],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("tenant_id", "actor_id"),
                        name="uq_on_membership_tenant_actor",
                    )
                ],
            },
        ),
        migrations.CreateModel(
            name="OpenNotionUsageLedger",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("tenant_id", models.CharField(db_index=True, max_length=128)),
                ("feature_id", models.CharField(max_length=32)),
                ("actor_id", models.CharField(max_length=128)),
                ("resource_id", models.CharField(max_length=128)),
                ("units_consumed", models.BigIntegerField(default=0)),
                ("cost_usd_micros", models.BigIntegerField(default=0)),
                ("sequence", models.PositiveBigIntegerField()),
                ("previous_hash", models.CharField(blank=True, max_length=64)),
                ("entry_hash", models.CharField(max_length=64)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
            ],
            options={
                "db_table": "open_notion_usage_ledger",
                "indexes": [
                    models.Index(
                        fields=["tenant_id", "feature_id", "created_at"],
                        name="idx_on_ledger_tenant_feat_ts",
                    )
                ],
                "constraints": [
                    models.UniqueConstraint(fields=("tenant_id", "sequence"), name="uq_on_ledger_sequence"),
                    models.CheckConstraint(
                        condition=models.Q(("cost_usd_micros__gte", 0), ("units_consumed__gte", 0)),
                        name="on_ledger_nonnegative",
                    ),
                ],
            },
        ),
        migrations.CreateModel(
            name="OpenNotionUsageView",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("tenant_id", models.CharField(db_index=True, max_length=128)),
                (
                    "idempotency_key",
                    models.CharField(blank=True, max_length=255, null=True),
                ),
                ("status", models.CharField(default="completed", max_length=32)),
                (
                    "domain_ref",
                    models.CharField(blank=True, db_index=True, default="", max_length=128),
                ),
                (
                    "actor_id",
                    models.CharField(blank=True, db_index=True, default="", max_length=128),
                ),
                ("risk_score", models.FloatField(db_index=True, default=0.0)),
                ("cost_usd_micros", models.BigIntegerField(db_index=True, default=0)),
                ("payload_json", models.JSONField(default=dict)),
                ("audit_checksum", models.CharField(max_length=64)),
                ("latency_ms", models.FloatField(default=0.0)),
                ("version", models.PositiveIntegerField(default=1)),
                ("is_deleted", models.BooleanField(default=False)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "db_table": "open_notion_usage_views",
                "indexes": [
                    models.Index(
                        condition=models.Q(("is_deleted", False)),
                        fields=["tenant_id", "-created_at", "-id"],
                        name="on_usage_views_page",
                    )
                ],
            },
        ),
    ]
