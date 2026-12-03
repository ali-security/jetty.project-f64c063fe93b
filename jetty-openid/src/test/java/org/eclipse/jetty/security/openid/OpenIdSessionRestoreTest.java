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

package org.eclipse.jetty.security.openid;

import java.io.IOException;
import java.net.URI;
import java.security.Principal;
import java.util.Map;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.api.ContentResponse;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.security.ConstraintMapping;
import org.eclipse.jetty.security.ConstraintSecurityHandler;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.session.DefaultSessionCacheFactory;
import org.eclipse.jetty.server.session.FileSessionDataStoreFactory;
import org.eclipse.jetty.server.session.NullSessionCacheFactory;
import org.eclipse.jetty.server.session.SessionCache;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.toolchain.test.jupiter.WorkDir;
import org.eclipse.jetty.toolchain.test.jupiter.WorkDirExtension;
import org.eclipse.jetty.util.security.Constraint;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * Tests that an OpenID authentication stored in a persistent session is still restored
 * when the password credentials of a SessionAuthentication are no longer serialized.
 */
@ExtendWith(WorkDirExtension.class)
public class OpenIdSessionRestoreTest
{
    public static final String CLIENT_ID = "testClient101";
    public static final String CLIENT_SECRET = "secret37989798";

    public WorkDir workDir;
    private OpenIdProvider openIdProvider;
    private Server server;
    private ServerConnector connector;
    private HttpClient client;
    private int idpRequests;

    private void start(String sessionCache, boolean persistAuthenticationCredentials) throws Exception
    {
        openIdProvider = new OpenIdProvider(CLIENT_ID, CLIENT_SECRET);
        openIdProvider.setUser(new OpenIdProvider.User("123456789", "Alice"));
        openIdProvider.start();

        server = new Server();
        connector = new ServerConnector(server);
        server.addConnector(connector);
        FileSessionDataStoreFactory sessionDataStoreFactory = new FileSessionDataStoreFactory();
        sessionDataStoreFactory.setStoreDir(workDir.getEmptyPathDir().toFile());
        server.addBean(sessionDataStoreFactory);
        if ("NULL".equals(sessionCache))
        {
            server.addBean(new NullSessionCacheFactory());
        }
        else
        {
            DefaultSessionCacheFactory sessionCacheFactory = new DefaultSessionCacheFactory();
            sessionCacheFactory.setEvictionPolicy("NEVER_EVICT".equals(sessionCache) ? SessionCache.NEVER_EVICT : SessionCache.EVICT_ON_SESSION_EXIT);
            server.addBean(sessionCacheFactory);
        }

        ServletContextHandler context = new ServletContextHandler(server, "/", ServletContextHandler.SESSIONS);
        context.addServlet(UserPage.class, "/*");

        Constraint constraint = new Constraint();
        constraint.setName(Constraint.__OPENID_AUTH);
        constraint.setRoles(new String[]{"**"});
        constraint.setAuthenticate(true);
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setConstraint(constraint);
        mapping.setPathSpec("/user/*");

        ConstraintSecurityHandler securityHandler = new ConstraintSecurityHandler();
        securityHandler.setRealmName("OpenID Connect Authentication");
        securityHandler.addConstraintMapping(mapping);
        OpenIdConfiguration configuration = new OpenIdConfiguration(openIdProvider.getProvider(), CLIENT_ID, CLIENT_SECRET);
        securityHandler.setLoginService(new OpenIdLoginService(configuration));
        securityHandler.setAuthenticator(new OpenIdAuthenticator(configuration, "/error"));
        securityHandler.setPersistAuthenticationCredentials(persistAuthenticationCredentials);
        context.setSecurityHandler(securityHandler);

        server.start();
        connector.setPort(connector.getLocalPort());
        openIdProvider.addRedirectUri("http://localhost:" + connector.getLocalPort() + OpenIdAuthenticator.J_SECURITY_CHECK);

        client = new HttpClient();
        client.setFollowRedirects(false);
        client.start();
    }

    @AfterEach
    public void stop() throws Exception
    {
        if (client != null)
            client.stop();
        if (openIdProvider != null)
            openIdProvider.stop();
        if (server != null)
            server.stop();
    }

    private ContentResponse get(String uri) throws Exception
    {
        ContentResponse response = client.GET(uri);
        int redirects = 0;
        while (HttpStatus.isRedirection(response.getStatus()) && redirects++ < 12)
        {
            URI next = URI.create(uri).resolve(response.getHeaders().get(HttpHeader.LOCATION));
            if ("/auth".equals(next.getPath()))
                idpRequests++;
            uri = next.toString();
            response = client.GET(uri);
        }
        return response;
    }

    @ParameterizedTest
    @CsvSource({
        "NULL,false",
        "NULL,true",
        "EVICT_ON_SESSION_EXIT,false",
        "EVICT_ON_SESSION_EXIT,true",
        "NEVER_EVICT,false",
        "NEVER_EVICT,true"
    })
    public void testOpenIdAuthenticationRestoredFromSessionStore(String sessionCache, boolean persistAuthenticationCredentials) throws Exception
    {
        start(sessionCache, persistAuthenticationCredentials);
        String app = "http://localhost:" + connector.getLocalPort();

        ContentResponse response = get(app + "/user/login");
        assertThat(response.getStatus(), is(HttpStatus.OK_200));
        assertThat(response.getContentAsString().trim(), is("userId: 123456789"));
        assertThat(idpRequests, is(1));

        // With the NEVER_EVICT cache the session is only written to the session store when the server is stopped.
        if ("NEVER_EVICT".equals(sessionCache))
        {
            server.stop();
            server.start();
        }

        // The authentication is restored from the session store without a redirect to the OpenID provider.
        response = client.GET(app + "/user/profile");
        assertThat(response.getStatus(), is(HttpStatus.OK_200));
        assertThat(response.getContentAsString().trim(), is("userId: 123456789"));
    }

    public static class UserPage extends HttpServlet
    {
        @Override
        protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException
        {
            response.setContentType("text/plain");
            Principal userPrincipal = request.getUserPrincipal();
            if (userPrincipal == null)
            {
                response.getWriter().println("not authenticated");
                return;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> claims = (Map<String, Object>)request.getSession().getAttribute(OpenIdAuthenticator.CLAIMS);
            response.getWriter().println("userId: " + claims.get("sub"));
        }
    }
}
