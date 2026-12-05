CREATE TABLE IF NOT EXISTS students(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL CHECK(plan IN ('A1','A2','A3','A4','K1','K2')),
  coach INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  archived_at TEXT
);
CREATE TABLE IF NOT EXISTS monthly_records(
  student_id TEXT NOT NULL REFERENCES students(id),month TEXT NOT NULL,included INTEGER NOT NULL DEFAULT 1,
  paid_cents INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(student_id,month)
);
CREATE TABLE IF NOT EXISTS stage_entries(
  id TEXT PRIMARY KEY,date TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('presenca','extra','falta','reposicao')),
  grp TEXT NOT NULL,start_time TEXT NOT NULL,end_time TEXT NOT NULL,note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
INSERT OR IGNORE INTO settings(key,value) VALUES('internship_cents','40000');
CREATE INDEX IF NOT EXISTS idx_stage_date ON stage_entries(date);
CREATE INDEX IF NOT EXISTS idx_month_records_month ON monthly_records(month);
