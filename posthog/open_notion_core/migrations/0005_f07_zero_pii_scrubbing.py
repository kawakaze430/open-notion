from pathlib import Path

import django.utils.timezone
from django.db import migrations, models

from posthog.uuidt import uuid7

INDEXES = [
    models.Index(fields=["tenant_id", "is_deleted", "-created_at"], name="idx_on_f07_tenant_del_ts"),
    models.Index(
        fields=["tenant_id", "actor_id", "idempotency_key"],
        condition=models.Q(idempotency_key__isnull=False),
        name="idx_on_f07_tenant_idem",
    ),
    models.Index(
        fields=["tenant_id", "created_at", "id"],
        condition=models.Q(is_deleted=False, payload_json__delivery__state__in=["pending", "retry"]),
        name="idx_on_f07_pending",
    ),
    models.Index(fields=["tenant_id", "domain_ref"], name="idx_on_f07_tenant_domain_ref"),
    models.Index(fields=["tenant_id", "-risk_score", "-cost_usd_micros"], name="idx_on_f07_tenant_risk_cost"),
]


class Migration(migrations.Migration):
    dependencies = [("open_notion_core", "0004_f20_stripe_receipt")]

    operations = [
        migrations.CreateModel(
            name="OpenNotionF07PiiScrubState",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid7,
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
            options={"db_table": "open_notion_core_f07_state_f07"},
        ),
        migrations.RunSQL(
            sql=Path(__file__).with_name("f07_zero_pii_scrubbing.sql").read_text(encoding="utf-8"),
            reverse_sql="; ".join(f"DROP INDEX {index.name}" for index in INDEXES),
            state_operations=[
                migrations.AddIndex(model_name="opennotionf07piiscrubstate", index=index) for index in INDEXES
            ],
        ),
    ]
