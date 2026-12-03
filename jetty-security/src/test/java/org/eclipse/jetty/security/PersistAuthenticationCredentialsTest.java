//
// ========================================================================
// Copyright (c) 1995 Mort Bay Consulting Pty Ltd and others.
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// https://www.eclipse.org/legal/epl-2.0, or the Apache License, Version 2.0
// which is available at https://www.apache.org/licenses/LICENSE-2.0.
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
// ========================================================================
//

package org.eclipse.jetty.security;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.http.HttpTester;
import org.eclipse.jetty.security.authentication.FormAuthenticator;
import org.eclipse.jetty.security.authentication.LoginAuthenticator;
import org.eclipse.jetty.security.authentication.SessionAuthentication;
import org.eclipse.jetty.server.Authentication;
import org.eclipse.jetty.server.HttpChannel;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.server.handler.AbstractHandler;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.server.session.FileSessionDataStoreFactory;
import org.eclipse.jetty.server.session.NullSessionCacheFactory;
import org.eclipse.jetty.server.session.SessionHandler;
import org.eclipse.jetty.toolchain.test.jupiter.WorkDir;
import org.eclipse.jetty.toolchain.test.jupiter.WorkDirExtension;
import org.eclipse.jetty.util.security.Constraint;
import org.eclipse.jetty.util.security.Credential;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests that the credentials used to authenticate a user are only persisted
 * with the session if explicitly configured to do so.
 */
@ExtendWith(WorkDirExtension.class)
public class PersistAuthenticationCredentialsTest
{
    private static final String USER = "persistUser";
    private static final String PASSWORD = "Pers1stS3cretPassw0rd";
    private static final String ROLE = "persistRole";
    private static final String ADMIN_ROLE = "persistAdmin";

    public WorkDir workDir;
    private final Semaphore _completed = new Semaphore(0);
    private File _storeDir;
    private LocalConnector _localConnector;
    private Server _server;
    private ConstraintSecurityHandler _securityHandler;

    @BeforeEach
    public void setup() throws Exception
    {
        _storeDir = workDir.getEmptyPathDir().toFile();

        _server = new Server();
        _localConnector = new LocalConnector(_server);
        // The session is saved when the request completes, which may be after the response is received.
        _localConnector.addBean(new HttpChannel.Listener()
        {
            @Override
            public void onComplete(Request request)
            {
                _completed.release();
            }
        });
        _server.addConnector(_localConnector);

        ContextHandler contextHandler = new ContextHandler();
        contextHandler.setContextPath("/ctx");
        SessionHandler sessionHandler = new SessionHandler();
        _securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(sessionHandler);
        sessionHandler.setHandler(_securityHandler);
        _securityHandler.setHandler(new AbstractHandler()
        {
            @Override
            public void handle(String target, Request baseRequest, HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException
            {
                baseRequest.setHandled(true);
                response.setStatus(HttpStatus.OK_200);
                response.setContentType("text/plain");
                response.getWriter().println("user=" + request.getRemoteUser());
            }
        });

        _securityHandler.addConstraintMapping(newConstraintMapping("/auth/*", ROLE));
        _securityHandler.addConstraintMapping(newConstraintMapping("/admin/*", ADMIN_ROLE));

        HashLoginService loginService = new HashLoginService("TestRealm");
        UserStore userStore = new UserStore();
        userStore.addUser(USER, Credential.getCredential(PASSWORD), new String[]{ROLE});
        loginService.setUserStore(userStore);
        _securityHandler.setLoginService(loginService);

        FileSessionDataStoreFactory sessionDataStoreFactory = new FileSessionDataStoreFactory();
        sessionDataStoreFactory.setStoreDir(_storeDir);
        _server.addBean(sessionDataStoreFactory);
        _server.addBean(new NullSessionCacheFactory());

        _server.setHandler(contextHandler);
    }

    @AfterEach
    public void shutdown() throws Exception
    {
        _server.stop();
    }

    private static ConstraintMapping newConstraintMapping(String pathSpec, String role)
    {
        Constraint constraint = new Constraint();
        constraint.setName(role);
        constraint.setAuthenticate(true);
        constraint.setRoles(new String[]{role});
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setPathSpec(pathSpec);
        mapping.setConstraint(constraint);
        return mapping;
    }

    private void useTestAuthenticator()
    {
        _securityHandler.setAuthenticator(new LoginAuthenticator()
        {
            @Override
            public String getAuthMethod()
            {
                return "TEST";
            }

            @Override
            public UserIdentity login(String username, Object password, ServletRequest request)
            {
                UserIdentity user = super.login(username, password, request);
                if (user != null)
                {
                    HttpSession session = ((HttpServletRequest)request).getSession(true);
                    Authentication cached = newSessionAuthentication(getAuthMethod(), user, password);
                    session.setAttribute(SessionAuthentication.__J_AUTHENTICATED, cached);
                }
                return user;
            }

            @Override
            public Authentication validateRequest(ServletRequest req, ServletResponse res, boolean mandatory) throws ServerAuthException
            {
                HttpServletRequest request = (HttpServletRequest)req;
                HttpServletResponse response = (HttpServletResponse)res;

                // Look for cached authentication
                HttpSession session = request.getSession(false);
                Authentication authentication = session == null ? null : (Authentication)session.getAttribute(SessionAuthentication.__J_AUTHENTICATED);

                // Has authentication been revoked, or could it not be restored from the session store?
                if ((authentication instanceof SessionAuthentication && !((SessionAuthentication)authentication).hasUserIdentity()) ||
                    (authentication instanceof Authentication.User && _loginService != null && !_loginService.validate(((Authentication.User)authentication).getUserIdentity())))
                {
                    session.removeAttribute(SessionAuthentication.__J_AUTHENTICATED);
                    authentication = null;
                }

                if (authentication != null)
                {
                    response.setHeader("source", "session");
                    return authentication;
                }

                response.setHeader("source", "login");
                UserIdentity userIdentity = login(USER, PASSWORD, request);
                return new UserAuthentication(getAuthMethod(), userIdentity);
            }

            @Override
            public boolean secureResponse(ServletRequest request, ServletResponse response, boolean mandatory, Authentication.User validatedUser)
            {
                return true;
            }
        });
    }

    private File[] listFiles()
    {
        File[] files = _storeDir.listFiles();
        if (files == null)
            return new File[0];
        return files;
    }

    /**
     * Wait for the single persisted session file to satisfy the given condition.
     * The session is written asynchronously to the response, so poll for it.
     */
    private String awaitSessionData(Predicate<String> condition) throws Exception
    {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        String data = null;
        while (System.nanoTime() < end)
        {
            File[] files = listFiles();
            if (files.length == 1)
            {
                try
                {
                    data = new String(Files.readAllBytes(files[0].toPath()), ISO_8859_1);
                    if (condition.test(data))
                        return data;
                }
                catch (IOException e)
                {
                    // The session file may be concurrently replaced, try again.
                    data = null;
                }
            }
            Thread.sleep(10);
        }
        throw new AssertionError("Timeout waiting for session data in " + _storeDir + ", last read: " + data);
    }

    /**
     * Wait for the session data to contain the persisted SessionAuthentication.
     * The roles are serialized after the credentials, so once the role is
     * found in the session data, the credentials field has been written.
     */
    private String awaitSessionAuthentication() throws Exception
    {
        return awaitSessionData(data -> data.contains(ROLE));
    }

    private static String getSessionId(HttpTester.Response response, String sessionId)
    {
        String setCookie = response.get(HttpHeader.SET_COOKIE);
        if (setCookie == null || !setCookie.contains("JSESSIONID="))
            return sessionId;
        return setCookie.split("JSESSIONID=")[1].split(";")[0];
    }

    private HttpTester.Response getResponse(String rawRequest) throws Exception
    {
        _completed.drainPermits();
        HttpTester.Response response = HttpTester.parseResponse(_localConnector.getResponse(rawRequest));
        // Wait for the request to be completed, so that the session has been saved.
        assertTrue(_completed.tryAcquire(10, TimeUnit.SECONDS));
        return response;
    }

    private HttpTester.Response get(String uri, String sessionId) throws Exception
    {
        StringBuilder request = new StringBuilder();
        request.append("GET ").append(uri).append(" HTTP/1.1\r\n");
        request.append("Host: local\r\n");
        request.append("Connection: close\r\n");
        if (sessionId != null)
            request.append("Cookie: JSESSIONID=").append(sessionId).append("\r\n");
        request.append("\r\n");
        return getResponse(request.toString());
    }

    private HttpTester.Response formLogin(String sessionId) throws Exception
    {
        String content = "j_username=" + USER + "&j_password=" + PASSWORD;
        String request = "POST /ctx/j_security_check HTTP/1.1\r\n" +
            "Host: local\r\n" +
            "Connection: close\r\n" +
            "Cookie: JSESSIONID=" + sessionId + "\r\n" +
            "Content-Type: application/x-www-form-urlencoded\r\n" +
            "Content-Length: " + content.length() + "\r\n" +
            "\r\n" +
            content;
        return getResponse(request);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    public void testPersistAuthenticationCredentials(boolean persistAuthenticationCredentials) throws Exception
    {
        useTestAuthenticator();
        if (persistAuthenticationCredentials)
            _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        HttpTester.Response response = get("/ctx/auth/hello", null);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("login"));
        String sessionId = getSessionId(response, null);

        // Check session data on disk to ensure the password is only in it if configured.
        if (persistAuthenticationCredentials)
            assertThat(awaitSessionAuthentication(), containsString(PASSWORD));
        else
            assertThat(awaitSessionAuthentication(), not(containsString(PASSWORD)));

        // Verify that we can load it from disk again.
        response = get("/ctx/auth/hello", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("session"));
        assertThat(response.getContent(), containsString("user=" + USER));
    }

    @Test
    public void testLegacySessionCredentialsCompatibility() throws Exception
    {
        useTestAuthenticator();
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        HttpTester.Response response = get("/ctx/auth/hello", null);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("login"));
        String sessionId = getSessionId(response, null);

        // Check session data on disk to ensure the password is in it.
        assertThat(awaitSessionAuthentication(), containsString(PASSWORD));

        // Restart the server with the mode to not save credentials to verify we can still read it.
        _server.stop();
        _securityHandler.setPersistAuthenticationCredentials(false);
        _server.start();

        // Verify that we can load it from disk again.
        response = get("/ctx/auth/hello", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("session"));

        // The credential is no longer stored in the SessionData.
        assertThat(awaitSessionData(data -> data.contains(ROLE) && !data.contains(PASSWORD)), not(containsString(PASSWORD)));
    }

    @Test
    public void testEnablePersistCredentials() throws Exception
    {
        useTestAuthenticator();
        _securityHandler.setPersistAuthenticationCredentials(false);
        _server.start();

        HttpTester.Response response = get("/ctx/auth/hello", null);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("login"));
        String sessionId = getSessionId(response, null);

        // The credential is not stored in the SessionData.
        assertThat(awaitSessionAuthentication(), not(containsString(PASSWORD)));

        // Restart the server with the setting to persist the credential.
        _server.stop();
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        // The persisted authentication has no credentials, and credentials are now required to
        // re-login, so the cached authentication cannot be restored. Rather than failing the
        // request, it is treated as unauthenticated and the user must authenticate.
        response = get("/ctx/auth/hello", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("login"));
        assertThat(response.getContent(), containsString("user=" + USER));

        // Now that persistence is enabled the re-login persists the credential.
        assertThat(awaitSessionData(data -> data.contains(ROLE) && data.contains(PASSWORD)), containsString(PASSWORD));
    }

    @Test
    public void testFormAuthenticationCredentialsNotPersisted() throws Exception
    {
        _securityHandler.setAuthenticator(new FormAuthenticator("/login", "/error", false));
        _server.start();

        HttpTester.Response response = get("/ctx/auth/info", null);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        assertThat(response.get(HttpHeader.LOCATION), containsString("/ctx/login"));
        String sessionId = getSessionId(response, null);

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        assertThat(response.get(HttpHeader.LOCATION), containsString("/ctx/auth/info"));
        sessionId = getSessionId(response, sessionId);

        // The password submitted to the FormAuthenticator must not be written to the session store.
        assertThat(awaitSessionAuthentication(), not(containsString(PASSWORD)));

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));

        // Restart the server, the authentication is restored from the session store without credentials.
        _server.stop();
        _server.start();

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));

        // The restored authentication only has the roles of the user.
        response = get("/ctx/admin/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.FORBIDDEN_403));

        assertThat(awaitSessionAuthentication(), not(containsString(PASSWORD)));
    }

    @Test
    public void testFormAuthenticationPersistCredentials() throws Exception
    {
        _securityHandler.setAuthenticator(new FormAuthenticator("/login", "/error", false));
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        HttpTester.Response response = get("/ctx/auth/info", null);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        String sessionId = getSessionId(response, null);

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        sessionId = getSessionId(response, sessionId);

        // The password is only persisted because it was explicitly configured.
        assertThat(awaitSessionAuthentication(), containsString(PASSWORD));

        // Restart the server, the authentication is restored by logging in again with the persisted credentials.
        _server.stop();
        _server.start();

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));
    }

    @Test
    public void testFormAuthenticationEnablePersistCredentials() throws Exception
    {
        _securityHandler.setAuthenticator(new FormAuthenticator("/login", "/error", false));
        _server.start();

        HttpTester.Response response = get("/ctx/auth/info", null);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        String sessionId = getSessionId(response, null);

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        sessionId = getSessionId(response, sessionId);
        assertThat(awaitSessionAuthentication(), not(containsString(PASSWORD)));

        // Restart the server with the setting to persist the credential.
        _server.stop();
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        // The persisted authentication has no credentials, and credentials are now required to
        // re-login, so the cached authentication cannot be restored. Rather than failing the
        // request (500), it is treated as unauthenticated and the user is sent to the login page.
        response = get("/ctx/auth/info", sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        assertThat(response.get(HttpHeader.LOCATION), containsString("/ctx/login"));
        sessionId = getSessionId(response, sessionId);

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        sessionId = getSessionId(response, sessionId);

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));

        // Now that persistence is enabled the re-login persists the credential.
        assertThat(awaitSessionData(data -> data.contains(ROLE) && data.contains(PASSWORD)), containsString(PASSWORD));
    }
}
