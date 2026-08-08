-- FortiGate Dashboard — database schema (structure only, no data)
-- Auto-created by fortigate_dashboard.py on first run; this file is for reference.


-- ── TABLES ──────────────────────────────────────────────
CREATE TABLE bandwidth_history (
            ts  INTEGER PRIMARY KEY,
            tx  REAL DEFAULT 0,
            rx  REAL DEFAULT 0
        );
CREATE TABLE ip_info (
            ip          TEXT PRIMARY KEY,
            dhcp_name   TEXT DEFAULT '',
            device_type TEXT DEFAULT '',
            last_ua     TEXT DEFAULT '',
            last_seen   INTEGER DEFAULT 0
        , mac TEXT DEFAULT '');
CREATE TABLE meta (
            key   TEXT PRIMARY KEY,
            value TEXT DEFAULT ''
        );
CREATE TABLE security_daily(
            day TEXT, severity TEXT, log_type TEXT, total INTEGER DEFAULT 0,
            PRIMARY KEY(day, severity, log_type));
CREATE TABLE security_events(
            day TEXT, srcip TEXT, log_type TEXT, threat TEXT,
            severity TEXT, action TEXT, category TEXT, dst_host TEXT,
            cnt INTEGER DEFAULT 0, last_seen TEXT,
            PRIMARY KEY(day, srcip, log_type, threat, dst_host));
CREATE TABLE system_stats (
            ts       INTEGER PRIMARY KEY,
            cpu      INTEGER DEFAULT 0,
            memory   INTEGER DEFAULT 0,
            sessions INTEGER DEFAULT 0
        );
CREATE TABLE web_activity (
            day         TEXT NOT NULL,
            srcip       TEXT NOT NULL,
            site_host   TEXT NOT NULL,
            dhcp_name   TEXT DEFAULT '',
            device_type TEXT DEFAULT '',
            category    TEXT DEFAULT '',
            cnt         INTEGER DEFAULT 0,
            last_seen   TEXT DEFAULT '',
            PRIMARY KEY (day, srcip, site_host)
        );

-- ── INDEXS ──────────────────────────────────────────────
CREATE INDEX idx_bw_ts  ON bandwidth_history(ts);
CREATE INDEX idx_sd_day ON security_daily(day);
CREATE INDEX idx_se_appmon ON security_events(srcip, threat, day, cnt, last_seen, category)
            WHERE log_type='app-ctrl' AND action!='block';
CREATE INDEX idx_se_day ON security_events(day);
CREATE INDEX idx_se_ip  ON security_events(srcip);
CREATE INDEX idx_se_sev ON security_events(severity);
CREATE INDEX idx_se_threat ON security_events(srcip, log_type, threat, day, severity, action, category, dst_host, cnt, last_seen)
            WHERE NOT (log_type='app-ctrl' AND action!='block');
CREATE INDEX idx_ss_ts  ON system_stats(ts);
CREATE INDEX idx_wa_day ON web_activity(day);
CREATE INDEX idx_wa_ip  ON web_activity(srcip);
