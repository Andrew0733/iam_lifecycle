package iam;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

/** Opens a SQLite connection and creates the schema. */
public final class Db {
    private Db() {}

    public static Connection open(String url) throws Exception {
        Connection c = DriverManager.getConnection(url);
        try (Statement s = c.createStatement()) {
            s.execute("PRAGMA foreign_keys = ON");
        }
        try (InputStream in = Db.class.getResourceAsStream("/schema.sql")) {
            String sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            for (String stmt : sql.split(";")) {
                if (!stmt.isBlank()) {
                    try (Statement s = c.createStatement()) {
                        s.execute(stmt);
                    }
                }
            }
        }
        return c;
    }
}
