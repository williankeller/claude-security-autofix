package com.example.service;

import java.util.*;
import javax.servlet.http.*;

public class SessionService {

    // VULNERABILITY: Using predictable session IDs
    private static long sessionCounter = 0;

    // VULNERABILITY: Storing sessions in memory without expiration
    private static Map<String, Map<String, Object>> sessions = new HashMap<>();

    // VULNERABILITY: Predictable session ID generation
    public String createSession(String userId) {
        String sessionId = "SESSION_" + (++sessionCounter);
        Map<String, Object> sessionData = new HashMap<>();
        sessionData.put("userId", userId);
        sessionData.put("createdAt", System.currentTimeMillis());
        sessions.put(sessionId, sessionData);
        return sessionId;
    }

    // VULNERABILITY: No session validation
    public Map<String, Object> getSession(String sessionId) {
        return sessions.get(sessionId);
    }

    // VULNERABILITY: Session fixation - accepting external session IDs
    public void setSession(String sessionId, String key, Object value) {
        if (!sessions.containsKey(sessionId)) {
            sessions.put(sessionId, new HashMap<>());
        }
        sessions.get(sessionId).put(key, value);
    }

    // VULNERABILITY: No session invalidation on logout
    public void logout(HttpServletRequest request) {
        // Just removes attribute but doesn't invalidate session
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.removeAttribute("user");
        }
    }

    // VULNERABILITY: Exposing all session data
    public Map<String, Map<String, Object>> getAllSessions() {
        return sessions;
    }

    // VULNERABILITY: No CSRF token validation
    public boolean validateRequest(HttpServletRequest request) {
        return request.getSession() != null;
    }
}
