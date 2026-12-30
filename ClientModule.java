import java.io.BufferedReader;
import java.io.IOException;

/**
 * Common interface for role-specific client modules.
 *
 * Only the Admin implementation exists at this point. Teammates implementing
 * the USER and AGENT modules later should implement this interface so that
 * Client.java can dispatch on the authenticated role without further changes
 * to the dispatch code.
 */
public interface ClientModule {

    /** The role this module handles. */
    Role getRole();

    /**
     * Runs the module's command loop using the given input source.
     * Returns when the user is done or the input stream ends.
     */
    void run(BufferedReader input) throws IOException;
}
