CREATE TABLE IF NOT EXISTS memory_version_provenance (
    memory_id TEXT PRIMARY KEY REFERENCES memories(id),
    principal TEXT,
    imported INTEGER NOT NULL DEFAULT 0 CHECK (imported IN (0,1)),
    reported_session TEXT,
    mission_id TEXT,
    claim_type TEXT NOT NULL CHECK (claim_type IN
        ('unspecified', 'user_claim', 'inference', 'hypothesis', 'verified_fact'))
)
