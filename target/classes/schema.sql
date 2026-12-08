-- Core identity table
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  department TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE','DISABLED'))
);
-- RBAC model: roles, permissions, and the mappings between them
CREATE TABLE IF NOT EXISTS roles (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS permissions (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS role_permissions (
  role TEXT NOT NULL REFERENCES roles(name),
  permission TEXT NOT NULL REFERENCES permissions(name),
  PRIMARY KEY (role, permission)
);
CREATE TABLE IF NOT EXISTS user_roles (
  user_id INTEGER NOT NULL REFERENCES users(id),
  role TEXT NOT NULL REFERENCES roles(name),
  PRIMARY KEY (user_id, role)
);
-- Birthright roles: what each department gets automatically (used by Joiner, Mover, Reinstate)
CREATE TABLE IF NOT EXISTS department_roles (
  department TEXT NOT NULL,
  role TEXT NOT NULL REFERENCES roles(name),
  PRIMARY KEY (department, role)
);
-- Segregation of Duties: pairs of roles that must never be held by the same user
CREATE TABLE IF NOT EXISTS sod_rules (
  role_a TEXT NOT NULL REFERENCES roles(name),
  role_b TEXT NOT NULL REFERENCES roles(name),
  PRIMARY KEY (role_a, role_b)
);
-- Audit trail for every change
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT DEFAULT CURRENT_TIMESTAMP,
  actor TEXT,
  action TEXT,
  target TEXT,
  detail TEXT
);
