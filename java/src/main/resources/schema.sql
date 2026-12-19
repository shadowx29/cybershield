CREATE TABLE IF NOT EXISTS java_users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username VARCHAR(100) UNIQUE NOT NULL,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(40) DEFAULT 'user',
  two_factor_secret VARCHAR(255),
  two_factor_enabled BOOLEAN DEFAULT FALSE,
  security_score INTEGER DEFAULT 50,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS java_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID,
  event_type VARCHAR(80),
  detail TEXT,
  risk_score INTEGER DEFAULT 0,
  category VARCHAR(80),
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_java_events_user ON java_events(user_id);
CREATE TABLE IF NOT EXISTS java_revoked_tokens (
  jti VARCHAR(64) PRIMARY KEY,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS java_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID,
  report_type VARCHAR(60),
  title VARCHAR(255),
  description TEXT,
  severity VARCHAR(40),
  status VARCHAR(40) DEFAULT 'submitted',
  details JSONB,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS java_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id UUID,
  filename VARCHAR(255),
  file_hash VARCHAR(128),
  file_size BIGINT,
  mime_type VARCHAR(120),
  uploaded_at TIMESTAMPTZ DEFAULT NOW()
);
