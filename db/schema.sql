CREATE TABLE IF NOT EXISTS events (
    id            BIGSERIAL PRIMARY KEY,
    created_at    TIMESTAMPTZ      NOT NULL DEFAULT now(),
    event_time    TIMESTAMPTZ      NOT NULL,
    source        TEXT             NOT NULL DEFAULT '',
    type          TEXT             NOT NULL,
    username      TEXT             NOT NULL DEFAULT '',
    src_ip        TEXT             NOT NULL DEFAULT '',
    dst_host      TEXT             NOT NULL DEFAULT '',
    message       TEXT             NOT NULL DEFAULT '',
    failed_count  INTEGER          NOT NULL DEFAULT 0,
    ports_scanned INTEGER          NOT NULL DEFAULT 0,
    class         TEXT             NOT NULL,
    confidence    DOUBLE PRECISION NOT NULL,
    score         INTEGER          NOT NULL,
    level         TEXT             NOT NULL,
    needs_review  BOOLEAN          NOT NULL DEFAULT FALSE,
    factors       JSONB            NOT NULL DEFAULT '[]',
    reasons       JSONB            NOT NULL DEFAULT '[]',
    missing       JSONB            NOT NULL DEFAULT '[]',
    explanation   TEXT             NOT NULL DEFAULT '',
    status        TEXT             NOT NULL DEFAULT 'new',
    final_class   TEXT             NOT NULL DEFAULT '',
    final_level   TEXT             NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_events_level  ON events (level);
CREATE INDEX IF NOT EXISTS idx_events_status ON events (status);
CREATE INDEX IF NOT EXISTS idx_events_review ON events (needs_review);

CREATE TABLE IF NOT EXISTS feedback (
    id         BIGSERIAL PRIMARY KEY,
    event_id   BIGINT      NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    analyst    TEXT        NOT NULL DEFAULT '',
    action     TEXT        NOT NULL,
    new_class  TEXT        NOT NULL DEFAULT '',
    new_level  TEXT        NOT NULL DEFAULT '',
    comment    TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_feedback_event ON feedback (event_id);
