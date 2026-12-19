CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY NOT NULL,
  expires_at_us INTEGER NOT NULL,
  record_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS approvals_expiry ON approvals (expires_at_us);

CREATE TABLE IF NOT EXISTS approval_refusals (
  approval_id TEXT NOT NULL REFERENCES approvals (id),
  agent TEXT NOT NULL,
  reason TEXT NOT NULL,
  refused_at_us INTEGER NOT NULL,
  alerted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (approval_id, agent)
);
