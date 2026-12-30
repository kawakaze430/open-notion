import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from django.core.management import call_command
from django.core.management.base import CommandError

from posthog.open_notion_core.features.f02_transport import METHOD, grpc, register_evaluator
from posthog.open_notion_core.models import OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_usage_views import key_for


@pytest.mark.django_db(transaction=True)
def test_bidirectional_stream_rejects_cross_tenant_idor() -> None:
    metadata = (("authorization", key_for()), ("idempotency-key", "stream-1"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        server = grpc.server(pool)
        register_evaluator(server)
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        try:
            with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
                call = channel.stream_stream(METHOD)
                for field in ("authorization", "idempotency-key", "evaluator-name"):
                    duplicate = (*metadata, (field, "first"), (field, "second"))
                    with pytest.raises(grpc.RpcError) as ambiguous:
                        list(call(iter([b'{"sequence":0,"text":"a"}']), metadata=duplicate, timeout=5))
                    assert ambiguous.value.code() == grpc.StatusCode.INVALID_ARGUMENT
                assert not OpenNotionUsageLedger.objects.exists()
                invalid = [b'{"sequence":0,"tenant_id":"99","text":"a"}']
                with pytest.raises(grpc.RpcError) as error:
                    list(call(iter(invalid), metadata=metadata, timeout=5))
                assert error.value.code() == grpc.StatusCode.PERMISSION_DENIED
                assert not OpenNotionUsageLedger.objects.exists()
                for _ in range(2):
                    frames = [b'{"sequence":0,"text":"a"}', b'{"sequence":1,"text":"b"}']
                    result = [
                        json.loads(data)
                        for data in call(iter(frames), metadata=(*metadata, ("trace-bin", b"trace")), timeout=5)
                    ]
                    assert len(result) == 3
                    assert result[-1]["completed"]["record"]["payload_json"]["accepted_chunks"] == 2
        finally:
            server.stop(0)
    assert OpenNotionUsageLedger.objects.get().units_consumed == 2


def test_listener_rejects_unbounded_worker_configuration() -> None:
    with pytest.raises(CommandError, match="1 to 64"):
        call_command("serve_evaluators", "--workers", "65", "--cert", "unused", "--key", "unused")
