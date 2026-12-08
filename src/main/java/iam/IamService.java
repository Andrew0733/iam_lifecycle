package iam;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * Minimal IAM / IGA engine:
 *  - RBAC (users -> roles -> permissions)
 *  - Segregation of Duties checks on every grant
 *  - Joiner / Mover / Leaver / Reinstate lifecycle
 *  - Access review (SoD violations and orphan access)
 *  - Audit log for every change
 */
public class IamService {

    public static class SodViolationException extends RuntimeException {
        public SodViolationException(String message) { super(message); }
    }

    private final Connection c;

    public IamService(Connection c) { this.c = c; }

    // ---------- Seed data (reference model) ----------

    public void seedReferenceData() throws SQLException {
        for (String r : new String[]{"AP_CLERK", "AP_APPROVER", "HR_ANALYST", "DEVELOPER", "PROD_DEPLOYER", "AUDITOR"})
            exec("INSERT OR IGNORE INTO roles(name) VALUES (?)", r);
        for (String p : new String[]{"create_payment", "approve_payment", "view_employee", "commit_code", "deploy_prod", "view_audit"})
            exec("INSERT OR IGNORE INTO permissions(name) VALUES (?)", p);

        String[][] rp = {
            {"AP_CLERK", "create_payment"}, {"AP_APPROVER", "approve_payment"},
            {"HR_ANALYST", "view_employee"}, {"DEVELOPER", "commit_code"},
            {"PROD_DEPLOYER", "deploy_prod"}, {"AUDITOR", "view_audit"}};
        for (String[] x : rp)
            exec("INSERT OR IGNORE INTO role_permissions(role, permission) VALUES (?, ?)", x[0], x[1]);

        String[][] dr = {
            {"Finance", "AP_CLERK"}, {"HR", "HR_ANALYST"},
            {"Engineering", "DEVELOPER"}, {"Compliance", "AUDITOR"}};
        for (String[] x : dr)
            exec("INSERT OR IGNORE INTO department_roles(department, role) VALUES (?, ?)", x[0], x[1]);

        exec("INSERT OR IGNORE INTO sod_rules(role_a, role_b) VALUES (?, ?)", "AP_CLERK", "AP_APPROVER");
        exec("INSERT OR IGNORE INTO sod_rules(role_a, role_b) VALUES (?, ?)", "DEVELOPER", "PROD_DEPLOYER");
    }

    // ---------- Lifecycle: Joiner / Mover / Leaver / Reinstate ----------

    /** Joiner: create the identity and give birthright access for the department. */
    public void joiner(String username, String department) throws SQLException {
        exec("INSERT INTO users(username, department, status) VALUES (?, ?, 'ACTIVE')", username, department);
        for (String role : birthrightRoles(department)) grantRole(username, role);
        audit("JOINER", username, "department=" + department);
    }

    /** Mover: remove ALL old access (prevents privilege creep) and grant the new department's birthright roles. */
    public void mover(String username, String newDepartment) throws SQLException {
        requireActive(username);
        long id = userId(username);
        String oldDepartment = queryStrings("SELECT department FROM users WHERE id=?", id).get(0);
        List<String> revoked = rolesOf(username);
        exec("DELETE FROM user_roles WHERE user_id=?", id);
        exec("UPDATE users SET department=? WHERE id=?", newDepartment, id);
        for (String role : birthrightRoles(newDepartment)) grantRole(username, role);
        audit("MOVER", username, oldDepartment + " -> " + newDepartment + ", revoked=" + revoked);
    }

    /** Leaver: disable the account and revoke every role. */
    public void leaver(String username) throws SQLException {
        long id = userId(username);
        List<String> revoked = rolesOf(username);
        exec("DELETE FROM user_roles WHERE user_id=?", id);
        exec("UPDATE users SET status='DISABLED' WHERE id=?", id);
        audit("LEAVER", username, "revoked=" + revoked);
    }

    /** Reinstate: re-enable a disabled account with birthright access only (not the old extra access). */
    public void reinstate(String username) throws SQLException {
        long id = userId(username);
        if (!"DISABLED".equals(status(username)))
            throw new IllegalStateException(username + " is not disabled, cannot reinstate");
        exec("UPDATE users SET status='ACTIVE' WHERE id=?", id);
        String dept = queryStrings("SELECT department FROM users WHERE id=?", id).get(0);
        for (String role : birthrightRoles(dept)) grantRole(username, role);
        audit("REINSTATE", username, "department=" + dept);
    }

    // ---------- Access control: grant with SoD, permission check ----------

    /** Grant a role. Denied if the user is not active or the grant would break a Segregation of Duties rule. */
    public void grantRole(String username, String role) throws SQLException {
        long id = userId(username);
        if (!"ACTIVE".equals(status(username)))
            throw new IllegalStateException("Cannot grant access to non-active user " + username);

        List<String> conflicts = queryStrings(
            "SELECT role FROM user_roles WHERE user_id=? AND role IN ("
          + "SELECT role_b FROM sod_rules WHERE role_a=? UNION SELECT role_a FROM sod_rules WHERE role_b=?)",
            id, role, role);
        if (!conflicts.isEmpty()) {
            audit("GRANT_DENIED_SOD", username, role + " conflicts with " + conflicts);
            throw new SodViolationException(
                "SoD violation: " + username + " already has " + conflicts + ", cannot add " + role);
        }
        exec("INSERT OR IGNORE INTO user_roles(user_id, role) VALUES (?, ?)", id, role);
        audit("GRANT_ROLE", username, role);
    }

    /** Authorization decision: active user + at least one role that carries the permission. */
    public boolean hasPermission(String username, String permission) throws SQLException {
        return !queryStrings(
            "SELECT rp.permission FROM users u "
          + "JOIN user_roles ur ON ur.user_id = u.id "
          + "JOIN role_permissions rp ON rp.role = ur.role "
          + "WHERE u.username=? AND u.status='ACTIVE' AND rp.permission=?",
            username, permission).isEmpty();
    }

    public List<String> rolesOf(String username) throws SQLException {
        return queryStrings(
            "SELECT ur.role FROM user_roles ur JOIN users u ON u.id = ur.user_id WHERE u.username=? ORDER BY ur.role",
            username);
    }

    // ---------- IGA: access review ----------

    /** Periodic review: finds existing SoD violations and disabled users that still hold access. */
    public List<String> accessReview() throws SQLException {
        List<String> findings = new ArrayList<>();
        findings.addAll(queryStrings(
            "SELECT u.username || ' holds conflicting roles ' || s.role_a || ' + ' || s.role_b "
          + "FROM sod_rules s "
          + "JOIN user_roles a ON a.role = s.role_a "
          + "JOIN user_roles b ON b.role = s.role_b AND b.user_id = a.user_id "
          + "JOIN users u ON u.id = a.user_id"));
        findings.addAll(queryStrings(
            "SELECT DISTINCT u.username || ' is DISABLED but still has access (orphan access)' "
          + "FROM users u JOIN user_roles ur ON ur.user_id = u.id WHERE u.status='DISABLED'"));
        return findings;
    }

    public List<String> auditTrail() throws SQLException {
        return queryStrings("SELECT action || ' | ' || target || ' | ' || COALESCE(detail,'') FROM audit_log ORDER BY id");
    }

    // ---------- Helpers ----------

    private List<String> birthrightRoles(String department) throws SQLException {
        return queryStrings("SELECT role FROM department_roles WHERE department=?", department);
    }

    private long userId(String username) throws SQLException {
        List<String> r = queryStrings("SELECT id FROM users WHERE username=?", username);
        if (r.isEmpty()) throw new IllegalArgumentException("Unknown user: " + username);
        return Long.parseLong(r.get(0));
    }

    private String status(String username) throws SQLException {
        return queryStrings("SELECT status FROM users WHERE username=?", username).get(0);
    }

    private void requireActive(String username) throws SQLException {
        userId(username);
        if (!"ACTIVE".equals(status(username)))
            throw new IllegalStateException(username + " is not active");
    }

    private void audit(String action, String target, String detail) throws SQLException {
        exec("INSERT INTO audit_log(actor, action, target, detail) VALUES ('system', ?, ?, ?)", action, target, detail);
    }

    private void exec(String sql, Object... args) throws SQLException {
        try (PreparedStatement p = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) p.setObject(i + 1, args[i]);
            p.executeUpdate();
        }
    }

    private List<String> queryStrings(String sql, Object... args) throws SQLException {
        List<String> out = new ArrayList<>();
        try (PreparedStatement p = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) p.setObject(i + 1, args[i]);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) out.add(r.getString(1));
            }
        }
        return out;
    }
}
