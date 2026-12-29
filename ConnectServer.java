// Implement all communication from user to server in this file

import java.io.*;
import java.net.*;
public class ConnectServer {
	Socket socket;
	DataOutputStream out;
	DataInputStream in;

	boolean establishConnection() {
		try {
			socket = new Socket("127.0.0.1", 5000);
			in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            System.out.println("Connected");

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
	boolean login(String username, String password) throws IOException {
	    if (!checkStatus()) {
	    	System.out.println("Connection not active");
	    	return false;
	    }

	    out.writeUTF("LOGIN");
	    out.writeUTF(username);
	    out.writeUTF(password);
	    out.flush();
	    return in.readUTF().equals("OK");   // waits for the server's answer
	}
	boolean newRegister(String username, String password) throws IOException{
		if (!checkStatus()) {
	    	System.out.println("Connection not active");
	    	return false;
	    }

	    out.writeUTF("REGISTER");
	    out.writeUTF(username);
	    out.writeUTF(password);
	    out.flush();
	    return in.readUTF().equals("OK");
	}
}