CREATE TABLE IF NOT EXISTS admin_audit (
  ts TEXT NOT NULL,
  host TEXT NOT NULL,
  agent TEXT NOT NULL,
  command TEXT NOT NULL,
  tier TEXT NOT NULL CHECK (tier IN ('routine', 'risky')),
  requester TEXT NOT NULL,
  approver TEXT,
  outcome TEXT NOT NULL,
  args_sha256 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_ts ON admin_audit (ts DESC);
