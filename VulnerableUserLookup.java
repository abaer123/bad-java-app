// INTENTIONALLY VULNERABLE CODE for testing SAST tools (e.g. GitHub CodeQL).
// Do not deploy or reuse.

import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class VulnerableUserLookup extends HttpServlet {

    private static final String DB_URL = "jdbc:h2:mem:testdb";

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        // Untrusted input taken straight from the HTTP request
        String username = request.getParameter("username");

        // VULNERABILITY: SQL injection (CWE-89).
        // User input is concatenated into the query instead of using a PreparedStatement.
        String query = "SELECT id, email FROM users WHERE username = '" + username + "'";

        try (Connection conn = DriverManager.getConnection(DB_URL, "sa", "");
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(query)) {

            StringBuilder out = new StringBuilder();
            while (rs.next()) {
                out.append(rs.getInt("id")).append(": ").append(rs.getString("email")).append("\n");
            }
            response.setContentType("text/plain");
            response.getWriter().write(out.toString());
        } catch (SQLException e) {
            response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
        }
    }
}
