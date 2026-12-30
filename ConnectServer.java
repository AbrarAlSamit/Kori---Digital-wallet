// Implement all communication from user to server in this file

import java.io.*;
import java.net.*;

/**
 * The only class that knows the wire protocol. Encapsulates socket
 * lifecycle and request/response encoding.
 *
 * The server host defaults to 127.0.0.1 and can be overridden for the
 * same-Wi-Fi demo with:  java -Dkori.server.host=192.168.x.x Client
 */
public class ConnectServer {
	private final String host;

	Socket socket;
	DataOutputStream out;
	DataInputStream in;

	public ConnectServer() {
		this(System.getProperty("kori.server.host", "127.0.0.1"));
	}

	public ConnectServer(String host) {
		this.host = host;
	}

	boolean establishConnection() {
		try {
			socket = new Socket(host, 5000);
			in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            System.out.println("Connected to " + host + ":5000");

        } catch (IOException e){
			System.out.println(e.getMessage());
			return false;
		}
		return true;
	}
	boolean checkStatus() {
		return socket != null
		&& socket.isConnected()
		&& !socket.isClosed();
	}
	void disconnect() {
		if(checkStatus() == false) return;
		try {
			out.writeUTF("exit");
			out.flush();
		} catch(IOException e) {
			System.out.println(e.getMessage());
		} finally {
			try {
				socket.close();
			} catch (IOException e) {
				System.out.println(e.getMessage());
			}
		}
	}

	/**
	 * Logs in and returns the authenticated role, or null on failure.
	 * The role is only returned after successful server-side verification.
	 */
	Role login(String username, String password) throws IOException {
	    if (!checkStatus()) {
	    	System.out.println("Connection not active");
	    	return null;
	    }

	    out.writeUTF("LOGIN");
	    out.writeUTF(username);
	    out.writeUTF(password);
	    out.flush();

	    String status = in.readUTF();
	    if (status.equals("SUCCESS")) {
	    	return Role.fromString(in.readUTF());
	    }
	    return null;   // DENIED -- wrong credentials
	}

	/** Registers a new account (role defaults to UNDEFINED on the server). */
	boolean newRegister(String username, String password) throws IOException{
		if (!checkStatus()) {
	    	System.out.println("Connection not active");
	    	return false;
	    }

	    out.writeUTF("REGISTER");
	    out.writeUTF(username);
	    out.writeUTF(password);
	    out.flush();
	    return in.readUTF().equals("SUCCESS");
	}

	// ------------------------------------------------------------------
	// Admin operations. Each sends the verb plus its fixed parameters,
	// then reads the standardized response code.
	// ------------------------------------------------------------------

	/** Lists all accounts as [username, role] pairs, or null on failure. */
	String[][] adminList() throws IOException {
		String status = send("ADMIN_LIST");
		if (!status.equals("SUCCESS")) return null;

		int count = Integer.parseInt(in.readUTF());
		String[][] rows = new String[count][2];
		for (int i = 0; i < count; i++) {
			String[] parts = in.readUTF().split(",", -1);
			rows[i][0] = parts[0];
			rows[i][1] = parts.length > 1 ? parts[1] : "";
		}
		return rows;
	}

	/** Returns [username, role] for one account, or null if not found. */
	String[] adminSearch(String username) throws IOException {
		String status = send("ADMIN_SEARCH", username);
		if (!status.equals("SUCCESS")) return null;

		String[] parts = in.readUTF().split(",", -1);
		return new String[] { parts[0], parts.length > 1 ? parts[1] : "" };
	}

	/** Creates a USER or AGENT account. */
	String adminCreate(String username, String password, Role role) throws IOException {
		return send("ADMIN_CREATE", username, password, role.name());
	}

	/** Changes an account's role (USER or AGENT; also classifies UNDEFINED). */
	String adminUpdateRole(String username, Role newRole) throws IOException {
		return send("ADMIN_UPDATE", username, newRole.name());
	}

	/** Resets an account's password (server generates a fresh salted hash). */
	String adminResetPassword(String username, String newPassword) throws IOException {
		return send("ADMIN_RESET_PASSWORD", username, newPassword);
	}

	/** Deletes an account. */
	String adminDelete(String username) throws IOException {
		return send("ADMIN_DELETE", username);
	}

	/** Sends a verb plus its parameters and returns the response code. */
	private String send(String... parts) throws IOException {
		if (!checkStatus()) {
			System.out.println("Connection not active");
			return "DENIED";
		}
		for (String part : parts)
			out.writeUTF(part);
		out.flush();
		return in.readUTF();
	}
}
