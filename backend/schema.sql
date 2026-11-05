CREATE TABLE IF NOT EXISTS scans (
    id BIGSERIAL PRIMARY KEY,
    source_url TEXT NOT NULL,
    final_url TEXT,
    dom_hash TEXT,
    visual_logo_hash TEXT,
    detected_brand TEXT,
    brand_confidence REAL,
    has_password_form BOOLEAN,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_scans_source_url ON scans (source_url);
CREATE INDEX IF NOT EXISTS idx_scans_detected_brand ON scans (detected_brand);
