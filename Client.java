import java.io.*;

// This Client file should branch out to different
// types of user [regular, agent]
// build on the current system or replace
// Client capabilities:
// type "connect" if client is not connected to server yet
// type "user" on terminal to input the username
// type "password" on terminal to input the password
// type "register" if you are a new user
// type "login" if already registered
// type "done" to close


// Next steps:
// make 2 types of clients, regular and agent.
// agents should have the unique ability to "cash in" to regular user
// regular users should be able to "send money" between each other
// maybe make a third type: admin? They will be able to "create" money out of
// thin air; to refill the agents.


public class Client{
    public static void main(String[] args){

        try {
            ConnectServer connection = new ConnectServer();
            connection.establishConnection();

            BufferedReader input = new BufferedReader(
                new InputStreamReader(System.in));

            String username = "";
            String password = "";

            String clientMessage;
            while((clientMessage = input.readLine()) != null) {

                if(clientMessage.equals("connect")) {
                    if(!connection.checkStatus())
                        connection.establishConnection();
                }
                else if(clientMessage.equals("user")) {
                    System.out.print("Username: ");
                    username = input.readLine();
                }
                else if(clientMessage.equals("password")) {
                    System.out.print("Password: ");
                    password = input.readLine();
                }
                else if(clientMessage.equals("login")) {
                    Role role = connection.login(username, password);
                    if (role == null) {
                        System.out.println("Login failed.");
                    }
                    else if (role == Role.ADMIN) {
                        // dispatch to the Admin module
                        new AdminClient(connection).run(input);
                    }
                    else {
                        // USER / AGENT / UNDEFINED modules are teammates' work;
                        // the dispatch point is ready, nothing else is built
                        System.out.println("Logged in as " + role.name()
                                + ". No module for this role yet.");
                    }
                } else if(clientMessage.equals("register")) {
                    System.out.println(
                        connection.newRegister(username, password) ? "SUCCESS" : "FAILED");
                }
                else if(clientMessage.equals("done")) {
                    connection.disconnect();
                    break;
                }

            }


        } catch(IOException e) {
            System.out.println(e.getMessage());
        }
    }
}
