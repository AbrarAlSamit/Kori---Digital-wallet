import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Explicit one-time migration tool for users.csv.
 *
 * Old schema:  username,password       (plaintext passwords)
 * New schema:  username,password_hash,role
 *
 * Run manually:  java CsvMigrator
 *
 * Safety rules implemented here:
 * - Pre-flight summary (absolute path, detected schema, row count) with
 *   operator confirmation before anything is touched.
 * - Timestamped backup (users.csv.bak.<yyyyMMdd-HHmmss>); the migration
 *   ABORTS if a backup file with that name already exists. Existing
 *   backups are never overwritten.
 * - Conversion writes to a temporary file, then an atomic move replaces
 *   the original. On any failure before the move, the original database
 *   is left completely untouched and the temp file is deleted.
 * - Plaintext passwords and generated hashes are never logged or displayed.
 *
 * After migration, assign the first ADMIN manually by editing one row's
 * role cell to ADMIN. Do not hardcode administrator credentials anywhere.
 */
public class CsvMigrator {

    static final String OLD_HEADER = "username,password";
    static final String NEW_HEADER = "username,password_hash,role";

    private static final Path FILE = Path.of("users.csv");
    private static final Path TMP = Path.of("users.csv.tmp");

    public static void main(String[] args) {
        try {
            if (!Files.exists(FILE)) {
                System.out.println("users.csv not found at: "
                        + FILE.toAbsolutePath());
                System.out.println("Start the migrator from the directory containing users.csv.");
                return;
            }

            List<String> lines = Files.readAllLines(FILE);
            String header = lines.isEmpty() ? "" : lines.get(0).trim();

            if (NEW_HEADER.equals(header)) {
                System.out.println("Database is already migrated (header: " + NEW_HEADER + "). Nothing to do.");
                return;
            }
            if (!OLD_HEADER.equals(header)) {
                System.out.println("Unrecognized schema. Expected header '" + OLD_HEADER
                        + "' but found '" + header + "'. Aborting.");
                return;
            }

            int dataRows = lines.size() - 1;

            // ---- pre-flight summary and operator confirmation ----
            System.out.println("=== Kori CSV Migration (one-time) ===");
            System.out.println("Database location : " + FILE.toAbsolutePath());
            System.out.println("Current schema   : " + OLD_HEADER);
            System.out.println("Target schema    : " + NEW_HEADER);
            System.out.println("Accounts to migrate: " + dataRows);
            System.out.println();
            System.out.println("WARNING: test this migration on a COPY of the database first.");
            System.out.println("A timestamped backup will be created before any change is made.");
            System.out.print("Type MIGRATE to continue, anything else to cancel: ");

            BufferedReader console = new BufferedReader(new InputStreamReader(System.in));
            String answer = console.readLine();
            if (answer == null || !answer.trim().equals("MIGRATE")) {
                System.out.println("Migration cancelled. Database untouched.");
                return;
            }

            // ---- timestamped backup (never overwrite an existing backup) ----
            String stamp = LocalDateTime.now()
                    .format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
            Path backup = Path.of("users.csv.bak." + stamp);
            if (Files.exists(backup)) {
                System.out.println("Backup '" + backup + "' already exists. Aborting "
                        + "(existing backups are never overwritten).");
                return;
            }
            Files.copy(FILE, backup);
            System.out.println("Backup created: " + backup);

            // ---- convert rows: hash each plaintext password, default role UNDEFINED ----
            List<String> converted = new ArrayList<>();
            converted.add(NEW_HEADER);
            for (int i = 1; i < lines.size(); i++) {
                String line = lines.get(i);
                if (line.isBlank()) continue;

                String[] values = line.split(",", -1);
                if (values.length < 2) {
                    throw new IOException("Malformed row at line " + (i + 1)
                            + " (expected at least username,password). Aborting.");
                }
                String username = values[0];
                String plaintext = values[1];

                String hash = PasswordHasher.hash(plaintext);
                converted.add(username + "," + hash + "," + Role.UNDEFINED);
            }

            // ---- safe replace: write temp file, then atomic move ----
            try {
                Files.write(TMP, converted);
                Files.move(TMP, FILE,
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(TMP);
            }

            System.out.println("Migration complete. " + (converted.size() - 1)
                    + " account(s) migrated to hashed passwords with role UNDEFINED.");
            System.out.println("Next step: manually set one account's role to ADMIN "
                    + "in users.csv to create the first administrator.");

        } catch (IOException e) {
            System.out.println("Migration FAILED: " + e.getMessage());
            System.out.println("The original database was left untouched.");
        }
    }

    /**
     * Schema check used by Server at startup. Returns true when the
     * database still uses the old plaintext schema and migration is required.
     */
    static boolean isOldSchema() throws IOException {
        if (!Files.exists(FILE)) return false;
        List<String> lines = Files.readAllLines(FILE);
        if (lines.isEmpty()) return false;
        return OLD_HEADER.equals(lines.get(0).trim());
    }
}
