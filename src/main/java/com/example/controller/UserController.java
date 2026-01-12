package com.example.controller;

import com.example.model.User;
import com.example.service.AuthService;
import javax.servlet.http.*;
import java.io.*;

public class UserController extends HttpServlet {

    private AuthService authService = new AuthService();

    // VULNERABILITY: XSS - reflecting user input without encoding
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String username = request.getParameter("username");
        String message = request.getParameter("message");

        response.setContentType("text/html");
        PrintWriter out = response.getWriter();

        // Direct reflection of user input - XSS vulnerability
        out.println("<html><body>");
        out.println("<h1>Welcome, " + username + "!</h1>");
        out.println("<p>Your message: " + message + "</p>");
        out.println("</body></html>");
    }

    // VULNERABILITY: XSS in error message
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String email = request.getParameter("email");

        response.setContentType("text/html");
        PrintWriter out = response.getWriter();

        if (!isValidEmail(email)) {
            // Reflecting user input in error message
            out.println("<html><body>");
            out.println("<p class='error'>Invalid email: " + email + "</p>");
            out.println("</body></html>");
            return;
        }

        out.println("<html><body><p>Email registered successfully!</p></body></html>");
    }

    // VULNERABILITY: Open redirect
    protected void handleRedirect(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String redirectUrl = request.getParameter("redirect");
        response.sendRedirect(redirectUrl);
    }

    // VULNERABILITY: Session fixation - not regenerating session
    protected void handleLogin(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String username = request.getParameter("username");
        String password = request.getParameter("password");

        if (authService.authenticate(username, password)) {
            // Should regenerate session here but doesn't
            HttpSession session = request.getSession();
            session.setAttribute("user", username);
            session.setAttribute("authenticated", true);
        }
    }

    // VULNERABILITY: Sensitive data in URL parameter
    protected void handlePasswordReset(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String token = request.getParameter("token");
        String newPassword = request.getParameter("password");
        // Password in URL will be logged in server logs, browser history, etc.
        authService.resetPassword(token, newPassword);
    }

    private boolean isValidEmail(String email) {
        return email != null && email.contains("@");
    }
}
