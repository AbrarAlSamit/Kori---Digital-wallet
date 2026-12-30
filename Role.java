/**
 * Account roles in the Kori system.
 *
 * UNDEFINED is the default role assigned to accounts created through
 * normal registration, and to pre-existing accounts after the one-time
 * CSV migration. An ADMIN can classify UNDEFINED accounts as USER or AGENT.
 */
public enum Role {
    UNDEFINED,
    USER,
    AGENT,
    ADMIN;

    /**
     * Parses a role string from the CSV file or the socket protocol.
     * Null, blank, or unknown values map to UNDEFINED so that pre-existing
     * records (which have no role cell) are preserved safely.
     */
    public static Role fromString(String s) {
        if (s == null) return UNDEFINED;
        String trimmed = s.trim();
        if (trimmed.isEmpty()) return UNDEFINED;
        try {
            return Role.valueOf(trimmed.toUpperCase());
        } catch (IllegalArgumentException e) {
            return UNDEFINED;
        }
    }
}
