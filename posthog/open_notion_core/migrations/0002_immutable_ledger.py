from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("open_notion_core", "0001_initial")]
    operations = [
        migrations.RunSQL(
            sql="""
                CREATE FUNCTION open_notion_reject_ledger_change() RETURNS trigger
                LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'Usage entries are append-only' USING ERRCODE = '23514';
                END;
                $$;
                CREATE TRIGGER open_notion_ledger_append_only
                BEFORE UPDATE OR DELETE ON open_notion_usage_ledger
                FOR EACH ROW EXECUTE FUNCTION open_notion_reject_ledger_change();
            """,
            reverse_sql="""
                DROP TRIGGER open_notion_ledger_append_only ON open_notion_usage_ledger;
                DROP FUNCTION open_notion_reject_ledger_change();
            """,
        ),
    ]
