import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

// This class handles database (csv files) interaction.
//
// Schema (after one-time migration via CsvMigrator):
//   username,password_hash,role
//
// Passwords are stored only as PBKDF2 hashes (see PasswordHasher).
// Hashes never leave this class: getUser/listUsers results must be
// filtered by the caller before sending anything to a client.
// Usernames are immutable account identifiers in this implementation.

public class UserStore {

    /** Outcome codes mapped by the server to the standardized protocol responses. */
    public enum Result {
        SUCCESS, DUPLICATE, VALIDATION_ERROR, NOT_FOUND
    }

    private final Path file = Path.of("users.csv");
    private final Path tmp = Path.of("users.csv.tmp");

    // first row holds the column headers
    private Map<String, String> find(String username) throws IOException {
        if (!Files.exists(file)) return null;
        List<String> lines = Files.readAllLines(file);
        if (lines.isEmpty()) return null;

        String[] header = lines.get(0).split(",");
        for (String line : lines.subList(1, lines.size())) {
            String[] values = line.split(",", -1);   // -1 keeps empty fields

            Map<String, String> user = new HashMap<>();
            for (int i = 0; i < header.length && i < values.length; i++)
                user.put(header[i], values[i]);

            if (username.equals(user.get("username"))) return user;
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Registration / login
    // ------------------------------------------------------------------

    /**
     * Normal registration. Defaults to role UNDEFINED; an ADMIN classifies
     * the account later. Kept as the two-argument signature so the existing
     * REGISTER flow is unchanged.
     */
    public synchronized Result register(String username, String password) throws IOException {
        return register(username, password, Role.UNDEFINED);
    }

    /**
     * Registration with an explicit role (used by ADMIN account creation,
     * which must pass USER or AGENT; the server enforces that rule).
     */
    public synchronized Result register(String username, String password, Role role) throws IOException {
        if (!validUsername(username) || !validPassword(password)
                || find(username) != null) {
            return find(username) != null ? Result.DUPLICATE : Result.VALIDATION_ERROR;
        }

        // create the header if the file is missing or empty
        if (!Files.exists(file) || Files.size(file) == 0)
            Files.writeString(file, "username,password_hash,role" + System.lineSeparator());

        String content = Files.readString(file);
        String[] header = content.lines().findFirst().orElseThrow().split(",");

        Map<String, String> user = Map.of(
                "username", username,
                "password_hash", PasswordHasher.hash(password),
                "role", role.name());
        List<String> values = new ArrayList<>();
        for (String column : header)
            values.add(user.getOrDefault(column, ""));

        // don't glue the new user onto an unfinished last line
        String prefix = content.endsWith("\n") ? "" : System.lineSeparator();

        Files.writeString(file, prefix + String.join(",", values) + System.lineSeparator(),
                StandardOpenOption.APPEND);
        return Result.SUCCESS;
    }

    /** Verifies a login attempt against the stored PBKDF2 hash. */
    public synchronized boolean validate(String username, String password) throws IOException {
        Map<String, String> user = find(username);
        return user != null && !password.isEmpty()
                && PasswordHasher.verify(password, user.get("password_hash"));
    }

    // ------------------------------------------------------------------
    // Admin CRUD support
    // ------------------------------------------------------------------

    /**
     * Returns the full record for one account (including the password hash).
     * The caller (server) is responsible for never sending the hash to a client.
     * Returns null when the account does not exist.
     */
    public synchronized Map<String, String> getUser(String username) throws IOException {
        return find(username);
    }

    /**
     * Returns all account records (including password hashes).
     * The caller (server) is responsible for never sending hashes to a client.
     */
    public synchronized List<Map<String, String>> listUsers() throws IOException {
        List<Map<String, String>> all = new ArrayList<>();
        if (!Files.exists(file)) return all;

        List<String> lines = Files.readAllLines(file);
        if (lines.isEmpty()) return all;

        String[] header = lines.get(0).split(",");
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank()) continue;
            String[] values = line.split(",", -1);

            Map<String, String> user = new HashMap<>();
            for (int i = 0; i < header.length && i < values.length; i++)
                user.put(header[i], values[i]);
            all.add(user);
        }
        return all;
    }

    /**
     * Changes an account's role. Usernames are immutable; this is the only
     * account attribute (besides the password) that can be modified.
     */
    public synchronized Result updateRole(String username, Role newRole) throws IOException {
        return rewriteRow(username, values -> {
            values[roleColumn()] = newRole.name();
            return values;
        });
    }

    /**
     * Resets an account's password. A fresh salt is generated by
     * PasswordHasher.hash. The old password is never read or exposed.
     */
    public synchronized Result resetPassword(String username, String newPassword) throws IOException {
        if (!validPassword(newPassword)) return Result.VALIDATION_ERROR;
        return rewriteRow(username, values -> {
            values[passwordColumn()] = PasswordHasher.hash(newPassword);
            return values;
        });
    }

    /** Deletes an account row. Permission rules are enforced by the server. */
    public synchronized Result deleteUser(String username) throws IOException {
        return rewriteRow(username, values -> null);   // null means: drop the row
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    /**
     * Read-modify-write of a single row: reads the file, applies the
     * transformation to the matching row (returning null deletes it),
     * writes to a temp file, then atomically replaces the original.
     * On any failure the original file is untouched.
     */
    private Result rewriteRow(String username,
            java.util.function.UnaryOperator<String[]> transform) throws IOException {
        if (!Files.exists(file)) return Result.NOT_FOUND;

        List<String> lines = Files.readAllLines(file);
        if (lines.isEmpty()) return Result.NOT_FOUND;

        String[] header = lines.get(0).split(",");
        int userCol = columnIndexOf(header, "username");
        if (userCol < 0) return Result.VALIDATION_ERROR;

        List<String> out = new ArrayList<>();
        out.add(lines.get(0));
        boolean found = false;

        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank()) continue;
            String[] values = line.split(",", -1);

            if (values.length > userCol && username.equals(values[userCol])) {
                found = true;
                String[] updated = transform.apply(values);
                if (updated != null)
                    out.add(String.join(",", updated));
                // null -> row deleted
            } else {
                out.add(line);
            }
        }

        if (!found) return Result.NOT_FOUND;

        try {
            Files.write(tmp, out);
            Files.move(tmp, file,
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
        return Result.SUCCESS;
    }

    private int columnIndexOf(String[] header, String column) {
        for (int i = 0; i < header.length; i++)
            if (header[i].equals(column)) return i;
        return -1;
    }

    private int roleColumn() { return 2; }
    private int passwordColumn() { return 1; }

    private boolean validUsername(String username) {
        return username != null && username.matches("\\w+");
    }

    private boolean validPassword(String password) {
        return password != null && !password.isEmpty()
                && !password.contains(",")
                && !password.contains("\n")
                && !password.contains("\r");
    }
}
