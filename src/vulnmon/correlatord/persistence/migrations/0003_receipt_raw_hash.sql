-- Step 4.1 (docs/design/step4.1-spool-evidence.md §5): the SHA-256 of the exact
-- accepted bytes, committed with the receipt. With message_id it names the
-- archive file done/<message_id>.<raw_sha256[:16]>.json. NULL for receipts
-- written before this migration.
ALTER TABLE ingestion_receipts ADD COLUMN raw_sha256 TEXT
    CHECK(raw_sha256 IS NULL OR (length(raw_sha256) = 64 AND raw_sha256 NOT GLOB '*[^0-9a-f]*'));
