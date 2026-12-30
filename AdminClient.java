import java.io.BufferedReader;
import java.io.IOException;

/**
 * Client-side Admin module. Exposes one business method per administrative
 * operation, all delegating to ConnectServer -- this class never touches
 * users.csv or sockets directly.
 *
 * The command loop in run() is a thin presentation layer only; all
 * permission rules are enforced on the server side.
 */
public class AdminClient implements ClientModule {

    private final ConnectServer connection;

    public AdminClient(ConnectServer connection) {
        this.connection = connection;
    }

    @Override
    public Role getRole() {
        return Role.ADMIN;
    }

    // ------------------------------------------------------------------
    // Business operations (one per admin protocol verb)
    // ------------------------------------------------------------------

    /** Lists all accounts as [username, role] pairs. */
    public String[][] listAccounts() throws IOException {
        return connection.adminList();
    }

    /** Searches one account; returns [username, role] or null. */
    public String[] searchAccount(String username) throws IOException {
        return connection.adminSearch(username);
    }

    /** Creates a USER or AGENT account. */
    public String createAccount(String username, String password, Role role) throws IOException {
        return connection.adminCreate(username, password, role);
    }

    /** Changes an account's role (USER or AGENT; classifies UNDEFINED). */
    public String updateAccountRole(String username, Role newRole) throws IOException {
        return connection.adminUpdateRole(username, newRole);
    }

    /** Resets an account's password. */
    public String resetPassword(String username, String newPassword) throws IOException {
        return connection.adminResetPassword(username, newPassword);
    }

    /** Deletes an account. */
    public String deleteAccount(String username) throws IOException {
        return connection.adminDelete(username);
    }

    // ------------------------------------------------------------------
    // Thin command loop (presentation only, no polished UI)
    // ------------------------------------------------------------------

    @Override
    public void run(BufferedReader input) throws IOException {
        System.out.println("Admin mode. Commands:");
        System.out.println("  list");
        System.out.println("  search <username>");
        System.out.println("  create <username> <password> <USER|AGENT>");
        System.out.println("  update <username> <USER|AGENT>");
        System.out.println("  reset <username> <newPassword>");
        System.out.println("  delete <username>");
        System.out.println("  done");

        String line;
        while ((line = input.readLine()) != null) {
            String[] args = line.trim().split("\\s+");
            if (args.length == 0 || args[0].isEmpty()) continue;
            String cmd = args[0].toLowerCase();

            try {
                if (cmd.equals("done")) {
                    return;
                }
                else if (cmd.equals("list") && args.length == 1) {
                    String[][] rows = listAccounts();
                    if (rows == null) { System.out.println("Request failed."); continue; }
                    System.out.println("Accounts (" + rows.length + "):");
                    for (String[] row : rows)
                        System.out.println("  " + row[0] + "  [" + row[1] + "]");
                }
                else if (cmd.equals("search") && args.length == 2) {
                    String[] row = searchAccount(args[1]);
                    if (row == null) System.out.println("NOT_FOUND");
                    else System.out.println(row[0] + "  [" + row[1] + "]");
                }
                else if (cmd.equals("create") && args.length == 4) {
                    Role role = Role.fromString(args[3]);
                    System.out.println(createAccount(args[1], args[2], role));
                }
                else if (cmd.equals("update") && args.length == 3) {
                    Role role = Role.fromString(args[2]);
                    System.out.println(updateAccountRole(args[1], role));
                }
                else if (cmd.equals("reset") && args.length == 3) {
                    System.out.println(resetPassword(args[1], args[2]));
                }
                else if (cmd.equals("delete") && args.length == 2) {
                    System.out.println(deleteAccount(args[1]));
                }
                else {
                    System.out.println("Unknown or malformed admin command.");
                }
            } catch (IOException e) {
                System.out.println("Connection error: " + e.getMessage());
                return;
            }
        }
    }
}
