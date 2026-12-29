import java.io.*;
import java.net.*;


// Core server file
// Can handle multiple clients simultaneously
public class Server {
    static final UserStore users = new UserStore(); 



    static boolean validateLogin(String username, String password) throws IOException {
        return users.validate(username, password);
    }
    static boolean validateRegistration(String username, String password) throws IOException {
        return users.register(username, password);
    }

    public static void main(String[] args) {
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

                if (message.equals("LOGIN")) {
                    String username = in.readUTF();
                    String password = in.readUTF();

                    if (validateLogin(username, password))
                        out.writeUTF("OK");
                    else
                        out.writeUTF("wrong creds");
                }
                if (message.equals("REGISTER")) {
                    String username = in.readUTF();
                    String password = in.readUTF();

                    if (validateRegistration(username, password))
                        out.writeUTF("OK");
                    else
                        out.writeUTF("invalid creds");
                }
            }

        } catch (EOFException e) {
            System.out.println("Client " + id + " disconnected");
        } catch (IOException e) {
            System.out.println("Client " + id + ": " + e.getMessage());
        }

        System.out.println("Closing connection " + id);
    }
}