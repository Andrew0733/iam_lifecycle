# IAM Lifecycle & Access Governance Engine (Java + SQLite)

A small Identity and Access Management / Identity Governance engine that models RBAC,
Segregation of Duties (SoD), least privilege, and the Joiner-Mover-Leaver-Reinstate lifecycle.

## Features
- RBAC: users -> roles -> permissions, with permission checks only for ACTIVE users
- SoD: every role grant is checked against conflict rules (e.g. AP_CLERK vs AP_APPROVER) and blocked on violation
- Least privilege: Joiner gets only department birthright roles
- Mover: all old access is revoked before new access is granted (prevents privilege creep)
- Leaver: account disabled and all roles revoked
- Reinstate: account re-enabled with birthright access only
- Access review (IGA): detects SoD violations and orphan access on disabled accounts
- Audit log for every change

## Run
    mvn compile exec:java

Requires JDK 17+ and Maven. The demo (Main.java) runs on an in-memory database.

## Files
- schema.sql: database design
- IamService.java: business logic
- Db.java: connection and schema setup
- Main.java: demo scenario
