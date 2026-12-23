CREATE TABLE IF NOT EXISTS java_users (
  id CHAR(36) PRIMARY KEY,
  username VARCHAR(100) UNIQUE NOT NULL,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(40) DEFAULT 'user',
  two_factor_secret VARCHAR(255),
  two_factor_enabled BOOLEAN DEFAULT FALSE,
  security_score INTEGER DEFAULT 50,
  created_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6)
);
CREATE TABLE IF NOT EXISTS java_events (
  id CHAR(36) PRIMARY KEY,
  user_id CHAR(36),
  event_type VARCHAR(80),
  detail TEXT,
  risk_score INTEGER DEFAULT 0,
  category VARCHAR(80),
  created_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6)
);
CREATE INDEX idx_java_events_user ON java_events(user_id);
CREATE TABLE IF NOT EXISTS java_revoked_tokens (
  jti VARCHAR(64) PRIMARY KEY,
  expires_at DATETIME(6) NOT NULL
);
CREATE TABLE IF NOT EXISTS java_reports (
  id CHAR(36) PRIMARY KEY,
  user_id CHAR(36),
  report_type VARCHAR(60),
  title VARCHAR(255),
  description TEXT,
  severity VARCHAR(40),
  status VARCHAR(40) DEFAULT 'submitted',
  details JSON,
  created_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6)
);
CREATE TABLE IF NOT EXISTS java_evidence (
  id CHAR(36) PRIMARY KEY,
  report_id CHAR(36),
  filename VARCHAR(255),
  file_hash VARCHAR(128),
  file_size BIGINT,
  mime_type VARCHAR(120),
  uploaded_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6)
);
