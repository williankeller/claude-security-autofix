package com.example.util;

import java.util.regex.Pattern;

public class InputValidator {

    // VULNERABILITY: Regex DoS (ReDoS) - catastrophic backtracking
    private static final Pattern EMAIL_PATTERN =
        Pattern.compile("^([a-zA-Z0-9]+)+@([a-zA-Z0-9]+\\.)+[a-zA-Z]{2,}$");

    // VULNERABILITY: Weak email validation allows injection
    public static boolean isValidEmail(String email) {
        return email != null && email.contains("@");
    }

    // VULNERABILITY: No length limit - potential DoS
    public static boolean isValidUsername(String username) {
        return username != null && username.matches("[a-zA-Z0-9_]+");
    }

    // VULNERABILITY: Allows null bytes and special characters
    public static String sanitizeInput(String input) {
        if (input == null) return "";
        return input.replace("<", "").replace(">", "");
    }

    // VULNERABILITY: Incomplete HTML sanitization
    public static String sanitizeHtml(String html) {
        if (html == null) return "";
        return html
            .replace("<script>", "")
            .replace("</script>", "");
    }

    // VULNERABILITY: Integer overflow not handled
    public static boolean isValidAge(String age) {
        try {
            int ageInt = Integer.parseInt(age);
            return ageInt > 0 && ageInt < 150;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    // VULNERABILITY: SSRF - no URL validation
    public static boolean isValidUrl(String url) {
        return url != null && (url.startsWith("http://") || url.startsWith("https://"));
    }
}
