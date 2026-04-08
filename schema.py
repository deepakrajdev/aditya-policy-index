"""
PolicyWatch — Database Layer
SQLite with full schema for documents, scrape jobs, alerts, chat history.
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "policywatch.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_conn()
    c = conn.cursor()

    c.executescript("""
    CREATE TABLE IF NOT EXISTS documents (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        title       TEXT NOT NULL,
        source      TEXT NOT NULL,          -- 'IRDAI' | 'SEBI' | 'DFS'
        category    TEXT NOT NULL,          -- 'Circular' | 'Notification' | 'Regulation' etc.
        doc_type    TEXT,                   -- more granular e.g. 'Master Circular'
        url         TEXT,                   -- original URL on regulator site
        pdf_path    TEXT,                   -- local saved path
        pub_date    TEXT,                   -- publication date string
        fetched_at  TEXT,                   -- ISO timestamp when we scraped it
        content_hash TEXT,                 -- MD5 of PDF bytes for change detection
        ai_summary  TEXT,                  -- cached Ollama summary
        impact_level TEXT DEFAULT 'Low',   -- 'High' | 'Medium' | 'Low'
        is_read     INTEGER DEFAULT 0,
        tags        TEXT DEFAULT '[]'       -- JSON array
    );

    CREATE TABLE IF NOT EXISTS scrape_jobs (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        source      TEXT NOT NULL,
        url         TEXT NOT NULL,
        section     TEXT,
        last_run    TEXT,
        last_hash   TEXT,       -- hash of page listing to detect new docs
        docs_found  INTEGER DEFAULT 0,
        status      TEXT DEFAULT 'pending',  -- 'ok' | 'error' | 'pending'
        error_msg   TEXT
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id      INTEGER REFERENCES documents(id),
        title       TEXT NOT NULL,
        body        TEXT,
        level       TEXT DEFAULT 'info',   -- 'critical' | 'warning' | 'info'
        created_at  TEXT,
        is_read     INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS chat_history (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id      INTEGER REFERENCES documents(id),
        role        TEXT NOT NULL,   -- 'user' | 'assistant'
        content     TEXT NOT NULL,
        created_at  TEXT
    );

    CREATE TABLE IF NOT EXISTS compliance_deadlines (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id      INTEGER REFERENCES documents(id),
        title       TEXT NOT NULL,
        deadline    TEXT NOT NULL,
        days_left   INTEGER,
        team        TEXT,
        status      TEXT DEFAULT 'pending'  -- 'pending' | 'done'
    );

    -- Seed scrape sources
    INSERT OR IGNORE INTO scrape_jobs (id, source, url, section) VALUES
      (1, 'IRDAI', 'https://irdai.gov.in/web/guest/notifications', 'Notifications'),
      (2, 'IRDAI', 'https://irdai.gov.in/web/guest/circulars', 'Circulars'),
      (3, 'IRDAI', 'https://irdai.gov.in/consolidated-gazette-notified-regulations', 'Gazette Regulations'),
      (4, 'IRDAI', 'https://irdai.gov.in/web/guest/orders', 'Orders'),
      (5, 'IRDAI', 'https://irdai.gov.in/web/guest/acts', 'Acts'),
      (6, 'IRDAI', 'https://irdai.gov.in/anti-money-laundering-and-cft', 'AML/CFT'),
      (7, 'SEBI',  'https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=1&ssid=3&smid=0', 'Circulars'),
      (8, 'SEBI',  'https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=2&ssid=22&smid=0', 'Master Circulars'),
      (9, 'SEBI',  'https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=3&ssid=33&smid=0', 'Regulations'),
      (10,'DFS',   'https://financialservices.gov.in/insurance-division/Acts-Rules', 'Acts & Rules');

    -- Seed known real documents
    INSERT OR IGNORE INTO documents 
        (id, title, source, category, doc_type, pub_date, impact_level, is_read, url)
    VALUES
      (1, 'IRDAI/ACTL/MSTCIR/MISC/89/6/2024 — Master Circular on Life Insurance Products',
          'IRDAI','Master Circular','Master Circular','2024-06-13','High',0,
          'https://irdai.gov.in/web/guest/notifications'),
      (2, 'Master Circular on Rural, Social Sector & Motor Third Party Obligations 2025',
          'IRDAI','Master Circular','Master Circular','2025-07-25','High',0,
          'https://irdai.gov.in/web/guest/circulars'),
      (3, 'IRDAI (Insurance Products) Regulations, 2024 — Gazette Notified',
          'IRDAI','Regulation','Gazette Regulation','2024-03-19','High',0,
          'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
      (4, 'IRDAI (Protection of Policyholder''s Interests, Operations & Allied Matters) Regulations, 2024',
          'IRDAI','Regulation','Gazette Regulation','2024-03-19','Medium',1,
          'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
      (5, 'IRDAI (Expenses of Management incl. Commission) Regulations, 2024',
          'IRDAI','Regulation','Gazette Regulation','2024-01-22','Medium',1,
          'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
      (6, 'Master Circular on Expenses of Management including Commission of Insurers, 2024',
          'IRDAI','Master Circular','Master Circular','2024-05-15','Medium',1,
          'https://irdai.gov.in/web/guest/circulars'),
      (7, 'Master Circular on Health Insurance Business, 2024',
          'IRDAI','Master Circular','Master Circular','2024-05-29','Medium',1,
          'https://irdai.gov.in/web/guest/circulars'),
      (8, 'Master Circular on Submission of Returns, 2024',
          'IRDAI','Master Circular','Master Circular','2024-06-14','Medium',1,
          'https://irdai.gov.in/web/guest/circulars'),
      (9, 'IRDAI (Actuarial, Finance and Investment Functions) Regulations, 2024',
          'IRDAI','Regulation','Gazette Regulation','2024-03-19','Medium',1,
          'https://irdai.gov.in/consolidated-gazette-notified-regulations'),
      (10,'SEBI (Research Analysts) (Second Amendment) Regulations, 2025',
          'SEBI','Regulation','Gazette Notification','2025-01-01','Low',1,
          'https://www.sebi.gov.in/sebiweb/home/HomeAction.do'),
      (11,'SEBI (Investment Advisers) (Second Amendment) Regulations, 2025',
          'SEBI','Regulation','Gazette Notification','2025-01-01','Low',1,
          'https://www.sebi.gov.in/sebiweb/home/HomeAction.do'),
      (12,'SEBI Master Circular — ICDR 2025',
          'SEBI','Master Circular','Master Circular','2026-02-01','Medium',0,
          'https://www.sebi.gov.in/sebiweb/home/HomeAction.do'),
      (13,'IRDAI AML/CFT Master Direction — Updated 2024',
          'IRDAI','AML/CFT','Master Direction','2024-08-01','Medium',1,
          'https://irdai.gov.in/anti-money-laundering-and-cft');

    -- Seed compliance deadlines
    INSERT OR IGNORE INTO compliance_deadlines (id, doc_id, title, deadline, days_left, team) VALUES
      (1, 2,  'Q3 Rural Obligation Return to IRDAI',      '2026-03-31', 22,  'Compliance, Operations'),
      (2, 13, 'AML Annual Review Submission',              '2026-04-30', 52,  'Compliance, Legal'),
      (3, 5,  'EoM Annual Return — Audit Committee Sign-off','2026-05-31',83, 'Finance, Actuarial'),
      (4, 11, 'SEBI KYC Update — Implementation Deadline', '2026-06-30', 113,'Distribution, IT'),
      (5, 1,  'IRDAI Annual Compliance Certificate',       '2026-09-30', 205,'Compliance');

    -- Seed initial alerts
    INSERT OR IGNORE INTO alerts (id, doc_id, title, body, level, created_at, is_read) VALUES
      (1, 1, 'Surrender Value Rules — Effective Now',
         'IRDAI Master Circular: SSV payable after 1st policy year. All traditional plans must be updated.',
         'critical','2024-10-01',0),
      (2, 2, 'Rural Obligation Targets FY26',
         'Must cover 25,000 Gram Panchayats. Quarterly reporting due within 30 days of quarter end.',
         'warning','2025-07-25',0),
      (3, 5, 'EoM Board Policy Review Due',
         'Annual Board-approved EoM & Commission Policy review required before FY end.',
         'warning','2026-03-01',0),
      (4, 12,'New Docs Detected — SEBI Portal',
         'Scraper detected 2 new documents. AI classification in progress.',
         'info','2026-03-09',0);
    """)

    conn.commit()
    conn.close()
    print("[DB] Initialized policywatch.db")


if __name__ == "__main__":
    init_db()
