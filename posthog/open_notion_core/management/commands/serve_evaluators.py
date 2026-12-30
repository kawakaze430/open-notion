"""Serve authenticated bidirectional evaluator streams over TLS."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from posthog.open_notion_core.features.f02_pipeline import MAX_BYTES
from posthog.open_notion_core.features.f02_transport import grpc, register_evaluator


class Command(BaseCommand):
    help = "Run the R07 evaluator gRPC service with TLS and a bounded RPC pool."

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument("--bind", default="127.0.0.1:8443")
        parser.add_argument("--cert", required=True, type=Path)
        parser.add_argument("--key", required=True, type=Path)
        parser.add_argument("--workers", type=int, default=8)

    def handle(self, *args: Any, **options: Any) -> None:
        limit = options["workers"]
        if not 1 <= limit <= 64:
            raise CommandError("Use 1 to 64 workers.")
        credentials = grpc.ssl_server_credentials(((options["key"].read_bytes(), options["cert"].read_bytes()),))
        with ThreadPoolExecutor(max_workers=limit) as workers:
            server = grpc.server(
                workers,
                maximum_concurrent_rpcs=limit,
                options=(("grpc.max_receive_message_length", MAX_BYTES),),
            )
            register_evaluator(server)
            if not server.add_secure_port(options["bind"], credentials):
                raise CommandError("Cannot bind the TLS evaluator listener.")
            server.start()
            try:
                server.wait_for_termination()
            finally:
                server.stop(5)
