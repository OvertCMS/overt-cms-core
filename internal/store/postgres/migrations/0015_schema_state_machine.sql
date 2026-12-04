-- Preserve post_type_schema_versions history when a post type is deleted so
-- schema drift checks can classify historical fingerprints as post_type_removed.
DO $$
DECLARE
    con_name TEXT;
BEGIN
    FOR con_name IN
        SELECT c.conname
        FROM pg_constraint c
        WHERE c.conrelid = 'post_type_schema_versions'::regclass
          AND c.contype = 'f'
          AND c.confrelid = 'post_types'::regclass
    LOOP
        EXECUTE format('ALTER TABLE post_type_schema_versions DROP CONSTRAINT %I', con_name);
    END LOOP;
END $$;
