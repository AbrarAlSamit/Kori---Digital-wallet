import java.io.*;
import java.net.*;


// Core server file
// Can handle multiple clients simultaneously
//
// Protocol rules:
// - Every recognized command has a fixed parameter count. The server
//   consumes ALL parameters of a request BEFORE any authorization check.
// - Unauthorized requests receive DENIED and the connection stays in
//   sync, so the next request on the same connection works normally.
// - Unknown commands receive INVALID_REQUEST and the connection is
//   closed (the expected parameter count is unknown).
// - Truncated requests (client disconnects mid-request) close the
//   connection safely via the EOFException path.
// - Standardized responses: SUCCESS, DENIED, NOT_FOUND, DUPLICATE,
//   VALIDATION_ERROR, SERVER_ERROR, INVALID_REQUEST.
// - Password hashes never leave this class: ADMIN_LIST / ADMIN_SEARCH
//   send username and role only.
public class Server {
    static final UserStore users = new UserStore();



    static boolean validateLogin(String username, String password) throws IOException {
        return users.validate(username, password);
    }
    static UserStore.Result validateRegistration(String username, String password) throws IOException {
        return users.register(username, password);
    }

    public static void main(String[] args) {
        try {
            if (CsvMigrator.isOldSchema()) {
                System.out.println("users.csv still uses the old plaintext schema.");
                System.out.println("Run 'java CsvMigrator' once to migrate, then start the server.");
                return;
            }
        } catch (IOException e) {
            System.out.println("Could not read users.csv: " + e.getMessage());
            return;
        }

        try (ServerSocket server = new ServerSocket(5000)) {
            System.out.println("Server started");
            System.out.println("Waiting for clients...");

            while (true) {
                Socket socket = server.accept();
                new Thread(() -> handleClient(socket)).start();
            }

        } catch (IOException e) {
            System.out.println(e.getMessage());
        }
    }


    // different clients in different threads
    // this function handles a single client
    static void handleClient(Socket socket) {
        int id = socket.getPort();   // to tell clients apart in the output
        System.out.println("Client " + id + " accepted");

        // per-connection session: set on successful LOGIN, used for
        // server-side authorization of every subsequent request
        String currentUser = null;
        Role currentRole = null;

        try (socket;
             DataOutputStream out =
                 new DataOutputStream(socket.getOutputStream());
             DataInputStream in =
                 new DataInputStream(socket.getInputStream())) {

            // Receive messages from this client
            while (true) {
                String message = in.readUTF();
                System.out.println("Client " + id + ": " + message);

                if (message.equals("exit")) {
                    break;
                }

                // ---- consume the complete request first, authorize after ----

                if (message.equals("LOGIN")) {
                    String username = in.readUTF();
                    String password = in.readUTF();

                    if (validateLogin(username, password)) {
                        currentUser = username;
                        currentRole = Role.fromString(
                                users.getUser(username).get("role"));
                        out.writeUTF("SUCCESS");
                        out.writeUTF(currentRole.name());
                    } else {
                        out.writeUTF("DENIED");
                    }
                }

                else if (message.equals("REGISTER")) {
                    String username = in.readUTF();
                    String password = in.readUTF();

                    out.writeUTF(toCode(validateRegistration(username, password)));
                }

                else if (message.equals("ADMIN_LIST")) {
                    // 0 parameters
                    if (!isAdmin(currentRole)) { out.writeUTF("DENIED"); continue; }

                    try {
                        var all = users.listUsers();
                        out.writeUTF("SUCCESS");
                        out.writeUTF(Integer.toString(all.size()));
                        for (var user : all) {
                            // username,role only -- never the password hash
                            out.writeUTF(user.getOrDefault("username", "")
                                    + "," + Role.fromString(user.get("role")).name());
                        }
                    } catch (IOException e) {
                        out.writeUTF("SERVER_ERROR");
                    }
                }

                else if (message.equals("ADMIN_SEARCH")) {
                    String username = in.readUTF();
                    if (!isAdmin(currentRole)) { out.writeUTF("DENIED"); continue; }

                    try {
                        var user = users.getUser(username);
                        if (user == null) {
                            out.writeUTF("NOT_FOUND");
                        } else {
                            out.writeUTF("SUCCESS");
                            out.writeUTF(user.getOrDefault("username", "")
                                    + "," + Role.fromString(user.get("role")).name());
                        }
                    } catch (IOException e) {
                        out.writeUTF("SERVER_ERROR");
                    }
                }

                else if (message.equals("ADMIN_CREATE")) {
                    String username = in.readUTF();
                    String password = in.readUTF();
                    String role = in.readUTF();
                    if (!isAdmin(currentRole)) { out.writeUTF("DENIED"); continue; }

                    // admin can create USER and AGENT accounts only
                    Role newRole = Role.fromString(role);
                    if (newRole != Role.USER && newRole != Role.AGENT) {
                        out.writeUTF("VALIDATION_ERROR");
                        continue;
                    }

                    try {
                        out.writeUTF(toCode(users.register(username, password, newRole)));
                    } catch (IOException e) {
                        out.writeUTF("SERVER_ERROR");
                    }
                }

                else if (message.equals("ADMIN_UPDATE")) {
                    String username = in.readUTF();
                    String newRole = in.readUTF();
                    if (!isAdmin(currentRole)) { out.writeUTF("DENIED"); continue; }

                    // existing ADMIN records are protected from ordinary CRUD
                    try {
                        var target = users.getUser(username);
                        if (target == null) { out.writeUTF("NOT_FOUND"); continue; }
                        if (Role.fromString(target.get("role")) == Role.ADMIN) {
                            out.writeUTF("DENIED");
                            continue;
                        }
                    } catch (IOException e) {
                        out.writeUTF("SERVER_ERROR");
                        continue;
                    }

                    // role changes may classify UNDEFINED accounts, but can
                    // only assign USER or AGENT -- never ADMIN
                    Role role = Role.fromString(newRole);
                    if (role != Role.USER && role != Role.AGENT) {
                        out.writeUTF("VALIDATION_ERROR");
                        continue;
                    }

                    try {
                        out.writeUTF(toCode(users.updateRole(username, role)));
                    } catch (IOException e) {
                        out.writeUTF("SERVER_ERROR");
                    }
                }

                else if (message.equals("ADMIN_RESET_PASSWORD")) {
                    String username = in.readUTF();
                    String newPassword = in.readUTF();
                    if (!isAdmin(currentRole)) { out.writeUTF("DENIED"); continue; }

                    // ADMIN records (including the admin's own) are
                    // protected from ordinary CRUD
                    try {
                        var target = users.getUser(username);
                        if (target == null) { out.writeUTF("NOT_FOUND"); continue; }
                        if (Role.fromString(target.get("role")) == Role.ADMIN) {
                            out.writeUTF("DENIED");
                            continue;
                        }
                        out.writeUTF(toCode(users.resetPassword(username, newPassword)));
                    } catch (IOException e) {
                        out.writeUTF("SERVER_ERROR");
                    }
                }

                else if (message.equals("ADMIN_DELETE")) {
                    String username = in.readUTF();
                    if (!isAdmin(currentRole)) { out.writeUTF("DENIED"); continue; }

                    // an admin cannot delete its own account
                    if (username.equals(currentUser)) { out.writeUTF("DENIED"); continue; }

                    // existing ADMIN records are protected from deletion
                    try {
                        var target = users.getUser(username);
                        if (target == null) { out.writeUTF("NOT_FOUND"); continue; }
                        if (Role.fromString(target.get("role")) == Role.ADMIN) {
                            out.writeUTF("DENIED");
                            continue;
                        }
                        out.writeUTF(toCode(users.deleteUser(username)));
                    } catch (IOException e) {
                        out.writeUTF("SERVER_ERROR");
                    }
                }

                else {
                    // unknown command: the expected parameter count is
                    // unknown, so the connection cannot be continued safely
                    out.writeUTF("INVALID_REQUEST");
                    break;
                }

                out.flush();
            }

        } catch (EOFException e) {
            System.out.println("Client " + id + " disconnected");
        } catch (IOException e) {
            System.out.println("Client " + id + ": " + e.getMessage());
        }

        System.out.println("Closing connection " + id);
    }

    private static boolean isAdmin(Role role) {
        return role == Role.ADMIN;
    }

    private static String toCode(UserStore.Result result) {
        switch (result) {
            case SUCCESS:         return "SUCCESS";
            case DUPLICATE:       return "DUPLICATE";
            case VALIDATION_ERROR:return "VALIDATION_ERROR";
            case NOT_FOUND:      return "NOT_FOUND";
            default:             return "SERVER_ERROR";
        }
    }
}
