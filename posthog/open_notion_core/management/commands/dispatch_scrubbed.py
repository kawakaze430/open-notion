"""Run a bounded dispatch pass for one tenant using operator-managed Kafka settings."""

import os
import json
from argparse import ArgumentParser
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from confluent_kafka import Producer

from posthog.open_notion_core.features.f07_dispatch import dispatch_due, kafka_publisher


class Command(BaseCommand):
    help = "Deliver due redacted events for one tenant."

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument("--tenant", required=True)
        parser.add_argument("--limit", type=int, default=20)

    def handle(self, *args: Any, **options: Any) -> None:
        tenant = options["tenant"]
        try:
            routes = json.loads(os.environ["OPEN_NOTION_PII_ROUTES"])[tenant]
            config = json.loads(os.environ["OPEN_NOTION_PII_KAFKA"])
        except (KeyError, ValueError, TypeError) as exc:
            raise CommandError("Configure Kafka and the tenant delivery routes.") from exc
        if not isinstance(config, dict) or config.get("security.protocol") not in ("SSL", "SASL_SSL"):
            raise CommandError("The Kafka connection must use TLS.")
        if not isinstance(routes, dict) or not routes or not all(isinstance(t, str) and t for t in routes.values()):
            raise CommandError("Invalid tenant routing table.")
        config.update({"enable.idempotence": True, "acks": "all", "enable.ssl.certificate.verification": True})
        count = dispatch_due(tenant, routes, kafka_publisher(Producer(config)), limit=options["limit"])
        self.stdout.write(f"Processed {count} events.")
