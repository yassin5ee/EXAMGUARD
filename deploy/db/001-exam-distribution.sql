BEGIN;

CREATE SCHEMA examguard;

CREATE TABLE examguard.exam_sessions (
    tenant varchar(32) NOT NULL CHECK (tenant ~ '^[a-z0-9][a-z0-9-]{1,31}$'),
    id uuid NOT NULL,
    teacher varchar(128) NOT NULL CHECK (length(teacher) > 0),
    title varchar(200) NOT NULL CHECK (length(btrim(title)) > 0),
    subject varchar(120) NOT NULL CHECK (length(btrim(subject)) > 0),
    exam_at timestamptz NOT NULL,
    opens_at timestamptz NOT NULL,
    closes_at timestamptz NOT NULL,
    published_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (tenant, id),
    CHECK (opens_at < closes_at),
    CHECK (revoked_at IS NULL OR (published_at IS NOT NULL AND revoked_at >= published_at))
);

CREATE TABLE examguard.exam_versions (
    tenant varchar(32) NOT NULL,
    id uuid NOT NULL,
    session_id uuid NOT NULL,
    number integer NOT NULL CHECK (number > 0),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    text_sha256 text NOT NULL CHECK (text_sha256 ~ '^[0-9a-f]{64}$'),
    key_version integer NOT NULL CHECK (key_version > 0),
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, session_id, number),
    UNIQUE (tenant, session_id, id),
    FOREIGN KEY (tenant, session_id) REFERENCES examguard.exam_sessions (tenant, id)
);

CREATE INDEX exam_versions_text_digest ON examguard.exam_versions (tenant, text_sha256, id);

CREATE TABLE examguard.exam_copies (
    tenant varchar(32) NOT NULL,
    id uuid NOT NULL,
    session_id uuid NOT NULL,
    version_id uuid NOT NULL,
    recipient varchar(128) NOT NULL CHECK (length(recipient) > 0),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    key_version integer NOT NULL CHECK (key_version > 0),
    download_count integer NOT NULL DEFAULT 0 CHECK (download_count BETWEEN 0 AND 3),
    PRIMARY KEY (tenant, id),
    UNIQUE (tenant, session_id, recipient),
    UNIQUE (tenant, id, recipient),
    FOREIGN KEY (tenant, session_id, version_id)
        REFERENCES examguard.exam_versions (tenant, session_id, id)
);

CREATE INDEX exam_copies_pdf_digest ON examguard.exam_copies (tenant, sha256, id);
CREATE INDEX exam_copies_version ON examguard.exam_copies (tenant, version_id, id);

CREATE TABLE examguard.download_receipts (
    tenant varchar(32) NOT NULL,
    id uuid NOT NULL,
    copy_id uuid NOT NULL,
    recipient varchar(128) NOT NULL,
    downloaded_at timestamptz NOT NULL,
    key_version integer NOT NULL CHECK (key_version > 0),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, copy_id, recipient) REFERENCES examguard.exam_copies (tenant, id, recipient)
);

CREATE INDEX download_receipts_copy ON examguard.download_receipts (tenant, copy_id);

-- Encode the timestamp as UTC epoch seconds to make hashes independent of the session time zone.
CREATE FUNCTION examguard.audit_event_hash(text, bigint, text, text, uuid, timestamptz, text, bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $hash$
    SELECT sha256(convert_to(jsonb_build_array(
        $1, $2, $3, $4, $5, extract(epoch FROM $6), $7, encode($8, 'hex')
    )::text, 'UTF8'))
$hash$;

CREATE TABLE examguard.audit_events (
    tenant varchar(32) NOT NULL CHECK (tenant ~ '^[a-z0-9][a-z0-9-]{1,31}$'),
    event_no bigint NOT NULL CHECK (event_no > 0),
    action text NOT NULL,
    actor text NOT NULL,
    resource_id uuid,
    occurred_at timestamptz NOT NULL,
    outcome text NOT NULL,
    previous_hash bytea,
    previous_event_no bigint GENERATED ALWAYS AS (NULLIF(event_no - 1, 0)) STORED,
    event_hash bytea GENERATED ALWAYS AS (examguard.audit_event_hash(
        tenant, event_no, action, actor, resource_id, occurred_at, outcome, previous_hash
    )) STORED,
    PRIMARY KEY (tenant, event_no),
    UNIQUE (tenant, event_no, event_hash),
    CHECK ((event_no = 1 AND previous_hash IS NULL)
        OR (event_no > 1 AND previous_hash IS NOT NULL AND octet_length(previous_hash) = 32)),
    FOREIGN KEY (tenant, previous_event_no, previous_hash)
        REFERENCES examguard.audit_events (tenant, event_no, event_hash)
);

CREATE FUNCTION examguard.protect_audit_events() RETURNS trigger LANGUAGE plpgsql AS $append_only$
BEGIN
    RAISE EXCEPTION 'ExamGuard audit events are append-only' USING ERRCODE = '55000';
END;
$append_only$;

CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON examguard.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION examguard.protect_audit_events();

COMMIT;
