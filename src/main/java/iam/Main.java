package iam;

import java.sql.Connection;

/** Demo scenario that walks through the full identity lifecycle. */
public class Main {
    public static void main(String[] args) throws Exception {
        try (Connection c = Db.open("jdbc:sqlite::memory:")) {
            IamService iam = new IamService(c);
            iam.seedReferenceData();

            System.out.println("== 1. JOINER ==");
            iam.joiner("omar", "Engineering");
            System.out.println("omar roles: " + iam.rolesOf("omar"));
            System.out.println("omar can commit_code: " + iam.hasPermission("omar", "commit_code"));

            System.out.println("\n== 2. SEGREGATION OF DUTIES ==");
            try {
                iam.grantRole("omar", "PROD_DEPLOYER");
            } catch (IamService.SodViolationException e) {
                System.out.println("BLOCKED -> " + e.getMessage());
            }

            System.out.println("\n== 3. MOVER (Engineering -> Finance) ==");
            iam.mover("omar", "Finance");
            System.out.println("omar roles: " + iam.rolesOf("omar"));
            System.out.println("omar can commit_code (old access gone): " + iam.hasPermission("omar", "commit_code"));
            System.out.println("omar can create_payment: " + iam.hasPermission("omar", "create_payment"));

            System.out.println("\n== 4. LEAVER ==");
            iam.leaver("omar");
            System.out.println("omar roles: " + iam.rolesOf("omar"));
            System.out.println("omar can create_payment: " + iam.hasPermission("omar", "create_payment"));

            System.out.println("\n== 5. REINSTATE ==");
            iam.reinstate("omar");
            System.out.println("omar roles: " + iam.rolesOf("omar"));

            System.out.println("\n== 6. ACCESS REVIEW (IGA) ==");
            var findings = iam.accessReview();
            System.out.println(findings.isEmpty() ? "No findings" : findings);

            System.out.println("\n== AUDIT TRAIL ==");
            iam.auditTrail().forEach(System.out::println);
        }
    }
}
