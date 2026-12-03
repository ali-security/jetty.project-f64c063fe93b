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

import java.io.IOException;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.eclipse.jetty.security.authentication.DigestAuthenticator;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.handler.AbstractHandler;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.server.session.SessionHandler;
import org.eclipse.jetty.util.TypeUtil;
import org.eclipse.jetty.util.security.Constraint;
import org.eclipse.jetty.util.security.Password;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * <p>Tests that {@link DigestAuthenticator} hashes the digest inputs using UTF-8.</p>
 * <p>Hashing them with ISO-8859-1 maps every character above {@code U+00FF} to
 * {@code '?'}, so that a password containing such characters produces the very
 * same hash as the password where those characters have been replaced by
 * {@code '?'}; an attacker may therefore authenticate without knowing the
 * real password.</p>
 */
public class DigestAuthenticatorCharsetTest
{
    private static final String REALM = "TestRealm";
    private static final String URI_PATH = "/ctx/auth/info";
    private static final String CNONCE = "1234567890";

    private static final String UTF8_USER = "user";
    // The real password contains characters above U+00FF (EURO SIGN),
    // which cannot be represented in ISO-8859-1.
    // @checkstyle-disable-check : AvoidEscapedUnicodeCharactersCheck
    private static final String UTF8_PASSWORD = "p\u20ACssw\u20ACrd";
    // ISO-8859-1 encodes every character above U+00FF as '?', so this all-ASCII
    // password has exactly the same ISO-8859-1 bytes as the real one.
    private static final String COLLIDING_PASSWORD = "p?ssw?rd";
    // Another password that also collapses to "p?ssw?rd" in ISO-8859-1.
    private static final String OTHER_UTF8_PASSWORD = "p\u4F60ssw\u4F60rd";

    private static final String ASCII_USER = "ascii";
    private static final String ASCII_PASSWORD = "password";

    private Server _server;
    private LocalConnector _connector;

    @BeforeEach
    public void setUp() throws Exception
    {
        _server = new Server();
        _connector = new LocalConnector(_server);
        _server.setConnectors(new Connector[]{_connector});

        ContextHandler contextHandler = new ContextHandler();
        contextHandler.setContextPath("/ctx");
        _server.setHandler(contextHandler);

        SessionHandler sessionHandler = new SessionHandler();
        contextHandler.setHandler(sessionHandler);

        TestLoginService loginService = new TestLoginService(REALM);
        loginService.putUser(UTF8_USER, new Password(UTF8_PASSWORD), new String[]{"user"});
        loginService.putUser(ASCII_USER, new Password(ASCII_PASSWORD), new String[]{"user"});
        _server.addBean(loginService);

        Constraint constraint = new Constraint();
        constraint.setAuthenticate(true);
        constraint.setName("auth");
        constraint.setRoles(new String[]{Constraint.ANY_ROLE});
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setPathSpec("/auth/*");
        mapping.setConstraint(constraint);

        ConstraintSecurityHandler security = new ConstraintSecurityHandler();
        security.setAuthenticator(new DigestAuthenticator());
        security.setConstraintMappings(Collections.singletonList(mapping), Collections.singleton("user"));
        security.setHandler(new AbstractHandler()
        {
            @Override
            public void handle(String target, Request baseRequest, HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException
            {
                baseRequest.setHandled(true);
                response.setStatus(HttpServletResponse.SC_OK);
            }
        });
        sessionHandler.setHandler(security);

        _server.start();
    }

    @AfterEach
    public void tearDown() throws Exception
    {
        if (_server != null)
            _server.stop();
    }

    @Test
    public void testNonLatin1PasswordCannotBeImpersonated() throws Exception
    {
        String nonce = newNonce();

        // The attacker only knows the '?'-substituted password.
        String collidingResponse = digest(nonce, "1", UTF8_USER, COLLIDING_PASSWORD, UTF_8);
        // A client hashing the real password with ISO-8859-1 computes exactly
        // the same response: this collision is the vulnerability.
        assertEquals(digest(nonce, "1", UTF8_USER, UTF8_PASSWORD, ISO_8859_1), collidingResponse);

        // The attacker's guess must be rejected.
        assertThat(request(nonce, "1", UTF8_USER, collidingResponse), startsWith("HTTP/1.1 401 Unauthorized"));

        // A response for the real password, but hashed with the legacy
        // ISO-8859-1 encoding, must be rejected as well.
        String legacyResponse = digest(nonce, "2", UTF8_USER, UTF8_PASSWORD, ISO_8859_1);
        assertThat(request(nonce, "2", UTF8_USER, legacyResponse), startsWith("HTTP/1.1 401 Unauthorized"));

        // Only the real password, hashed with UTF-8, authenticates.
        String validResponse = digest(nonce, "3", UTF8_USER, UTF8_PASSWORD, UTF_8);
        assertThat(request(nonce, "3", UTF8_USER, validResponse), startsWith("HTTP/1.1 200 OK"));
    }

    @Test
    public void testDifferentNonLatin1PasswordIsRejected() throws Exception
    {
        String nonce = newNonce();

        // A completely different password that also collapses to "p?ssw?rd"
        // once encoded with ISO-8859-1.
        String otherResponse = digest(nonce, "1", UTF8_USER, OTHER_UTF8_PASSWORD, ISO_8859_1);
        assertEquals(digest(nonce, "1", UTF8_USER, UTF8_PASSWORD, ISO_8859_1), otherResponse);
        assertThat(request(nonce, "1", UTF8_USER, otherResponse), startsWith("HTTP/1.1 401 Unauthorized"));

        // The same password hashed with UTF-8 must not authenticate either.
        String otherUtf8Response = digest(nonce, "2", UTF8_USER, OTHER_UTF8_PASSWORD, UTF_8);
        assertThat(request(nonce, "2", UTF8_USER, otherUtf8Response), startsWith("HTTP/1.1 401 Unauthorized"));
    }

    @Test
    public void testAsciiPasswordIsUnaffected() throws Exception
    {
        String nonce = newNonce();

        // ASCII is encoded identically by UTF-8 and ISO-8859-1, so digest
        // authentication of ASCII credentials is unchanged by the fix.
        assertEquals(digest(nonce, "1", ASCII_USER, ASCII_PASSWORD, ISO_8859_1),
            digest(nonce, "1", ASCII_USER, ASCII_PASSWORD, UTF_8));

        String validResponse = digest(nonce, "1", ASCII_USER, ASCII_PASSWORD, UTF_8);
        assertThat(request(nonce, "1", ASCII_USER, validResponse), startsWith("HTTP/1.1 200 OK"));

        String wrongResponse = digest(nonce, "2", ASCII_USER, "WRONG", UTF_8);
        assertThat(request(nonce, "2", ASCII_USER, wrongResponse), startsWith("HTTP/1.1 401 Unauthorized"));
    }

    @Test
    public void testChallengeAdvertisesUTF8Charset() throws Exception
    {
        String challenge = _connector.getResponse("GET " + URI_PATH + " HTTP/1.0\r\n\r\n");
        assertThat(challenge, startsWith("HTTP/1.1 401 Unauthorized"));
        assertThat(challenge, containsString(", charset=UTF-8"));
    }

    private String newNonce() throws Exception
    {
        String challenge = _connector.getResponse("GET " + URI_PATH + " HTTP/1.0\r\n\r\n");
        assertThat(challenge, startsWith("HTTP/1.1 401 Unauthorized"));
        Matcher matcher = Pattern.compile("nonce=\"([^\"]*)\",").matcher(challenge);
        assertTrue(matcher.find());
        return matcher.group(1);
    }

    private String digest(String nonce, String nc, String username, String password, Charset charset) throws Exception
    {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] ha1 = md.digest((username + ":" + REALM + ":" + password).getBytes(charset));
        byte[] ha2 = md.digest(("GET:" + URI_PATH).getBytes(charset));
        String a3 = TypeUtil.toString(ha1, 16) + ":" + nonce + ":" + nc + ":" +
            CNONCE + ":auth:" + TypeUtil.toString(ha2, 16);
        return TypeUtil.toString(md.digest(a3.getBytes(charset)), 16);
    }

    private String request(String nonce, String nc, String username, String response) throws Exception
    {
        return _connector.getResponse("GET " + URI_PATH + " HTTP/1.0\r\n" +
            "Authorization: Digest username=\"" + username + "\", qop=auth, cnonce=\"" + CNONCE + "\", " +
            "uri=\"" + URI_PATH + "\", realm=\"" + REALM + "\", " +
            "nc=" + nc + ", " +
            "nonce=\"" + nonce + "\", " +
            "response=\"" + response + "\"\r\n" +
            "\r\n");
    }
}
