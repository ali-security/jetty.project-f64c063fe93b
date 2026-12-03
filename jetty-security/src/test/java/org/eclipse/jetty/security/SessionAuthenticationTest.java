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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

import org.eclipse.jetty.security.authentication.SessionAuthentication;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.util.security.Credential;
import org.eclipse.jetty.util.security.Password;
import org.junit.jupiter.api.Test;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_16BE;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * SessionAuthenticationTest
 *
 */
public class SessionAuthenticationTest
{
    /**
     * Check that a SessionAuthenticator is serializable, and that
     * the deserialized SessionAuthenticator contains the same authentication
     * and authorization information.
     */
    @Test
    public void testSessionAuthenticationSerialization()
        throws Exception
    {

        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = new TestLoginService("SessionAuthTest");
        Password pwd = new Password("foo");
        loginService.putUser("foo", pwd, new String[]{"boss", "worker"});
        securityHandler.setLoginService(loginService);
        securityHandler.setAuthMethod("FORM");
        UserIdentity user = loginService.login("foo", pwd, null);
        assertNotNull(user);
        assertNotNull(user.getUserPrincipal());
        assertEquals("foo", user.getUserPrincipal().getName());
        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", user, pwd);
        assertTrue(sessionAuth.isUserInRole(null, "boss"));
        contextHandler.handle(new Runnable()
        {
            public void run()
            {
                try
                {
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    ObjectOutputStream oos = new ObjectOutputStream(baos);
                    oos.writeObject(sessionAuth);
                    oos.close();
                    ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()));
                    SessionAuthentication reactivatedSessionAuth = (SessionAuthentication)ois.readObject();
                    assertNotNull(reactivatedSessionAuth);
                    assertNotNull(reactivatedSessionAuth.getUserIdentity());
                    assertNotNull(reactivatedSessionAuth.getUserIdentity().getUserPrincipal());
                    assertEquals("foo", reactivatedSessionAuth.getUserIdentity().getUserPrincipal().getName());
                    assertNotNull(reactivatedSessionAuth.getUserIdentity().getSubject());
                    assertTrue(reactivatedSessionAuth.isUserInRole(null, "boss"));
                }
                catch (Exception e)
                {
                    fail(e);
                }
            }
        });
    }

    private static final String SECRET = "S3ssionAuthS3cretPassw0rd";
    private static final String TOKEN = "S3ssionAuthT0kenValue";

    private static byte[] serialize(Object object) throws IOException
    {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos))
        {
            oos.writeObject(object);
        }
        return baos.toByteArray();
    }

    private static SessionAuthentication deserialize(ContextHandler contextHandler, byte[] bytes)
    {
        AtomicReference<Object> result = new AtomicReference<>();
        contextHandler.handle(() ->
        {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes)))
            {
                result.set(ois.readObject());
            }
            catch (Exception e)
            {
                result.set(e);
            }
        });
        if (result.get() instanceof Exception)
            fail((Exception)result.get());
        assertThat(result.get(), instanceOf(SessionAuthentication.class));
        return (SessionAuthentication)result.get();
    }

    private static SessionAuthentication newSessionAuthentication(ContextHandler contextHandler, UserIdentity user, Object credentials)
    {
        AtomicReference<SessionAuthentication> result = new AtomicReference<>();
        contextHandler.handle(() -> result.set(new SessionAuthentication("FORM", user, credentials)));
        assertNotNull(result.get());
        return result.get();
    }

    private static UserIdentity login(TestLoginService loginService)
    {
        UserIdentity user = loginService.login("foo", SECRET, null);
        assertNotNull(user);
        return user;
    }

    private static TestLoginService newLoginService(SecurityHandler securityHandler)
    {
        TestLoginService loginService = new TestLoginService("SessionAuthTest");
        loginService.putUser("foo", new Password(SECRET), new String[]{"boss", "worker"});
        securityHandler.setLoginService(loginService);
        securityHandler.setAuthMethod("FORM");
        return loginService;
    }

    /**
     * Check that by default the credentials of the user are not serialized with the
     * SessionAuthentication, and the user identity is restored from the name and roles.
     */
    @Test
    public void testSessionAuthenticationCredentialsNotSerialized() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = newLoginService(securityHandler);

        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET);
        byte[] bytes = serialize(sessionAuth);
        assertThat(new String(bytes, ISO_8859_1), not(containsString(SECRET)));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(NamePrincipal.class));
        assertNotNull(restored.getUserIdentity().getSubject());
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
        assertFalse(restored.isUserInRole(null, "admin"));

        // Serializing the restored authentication does not persist any credentials either.
        assertThat(new String(serialize(restored), ISO_8859_1), not(containsString(SECRET)));
    }

    /**
     * Check that the char[] and Credential forms of a password are not serialized either.
     */
    @Test
    public void testPasswordCredentialTypesNotSerialized() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = newLoginService(securityHandler);
        UserIdentity user = login(loginService);

        for (Object credentials : new Object[]{SECRET.toCharArray(), new Password(SECRET)})
        {
            SessionAuthentication sessionAuth = new SessionAuthentication("FORM", user, credentials);
            byte[] bytes = serialize(sessionAuth);
            String data = new String(bytes, ISO_8859_1);
            assertThat(data, not(containsString(SECRET)));
            // A char[] is serialized as 2 byte chars, check for that form too.
            assertThat(data, not(containsString(new String(SECRET.getBytes(UTF_16BE), ISO_8859_1))));
            assertThat(data, not(containsString(Password.class.getName())));

            SessionAuthentication restored = deserialize(contextHandler, bytes);
            assertTrue(restored.hasUserIdentity());
            assertTrue(restored.isUserInRole(null, "boss"));
        }
    }

    /**
     * Check that the credentials are only serialized if explicitly configured, in which
     * case the user is logged in again when the SessionAuthentication is deserialized.
     */
    @Test
    public void testSessionAuthenticationPersistCredentials() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = newLoginService(securityHandler);
        securityHandler.setPersistAuthenticationCredentials(true);

        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET, true);
        byte[] bytes = serialize(sessionAuth);
        assertThat(new String(bytes, ISO_8859_1), containsString(SECRET));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(UserPrincipal.class));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    /**
     * Check that an authentication persisted without credentials cannot be restored once
     * persistAuthenticationCredentials is enabled, as credentials are then required to re-login.
     */
    @Test
    public void testSessionAuthenticationWithoutCredentialsNotRestoredWhenPersistEnabled() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = newLoginService(securityHandler);

        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET, false);
        byte[] bytes = serialize(sessionAuth);
        assertThat(new String(bytes, ISO_8859_1), not(containsString(SECRET)));

        securityHandler.setPersistAuthenticationCredentials(true);
        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertFalse(restored.hasUserIdentity());
        assertThrows(IllegalStateException.class, restored::getUserIdentity);
    }

    /**
     * Check that a SessionAuthentication persisted before the roles were serialized (which
     * always contains the credentials) is restored by logging in again, and that the
     * credentials are no longer persisted when it is serialized again.
     */
    @Test
    public void testLegacySessionAuthenticationRestored() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = newLoginService(securityHandler);

        // Simulate the legacy serialized form, which has no roles but has the credentials.
        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET, true);
        Field roles = SessionAuthentication.class.getDeclaredField("_roles");
        roles.setAccessible(true);
        roles.set(sessionAuth, null);
        Field userIdentity = AbstractUserAuthentication.class.getDeclaredField("_userIdentity");
        userIdentity.setAccessible(true);
        userIdentity.set(sessionAuth, null);
        byte[] bytes = serialize(sessionAuth);
        assertThat(new String(bytes, ISO_8859_1), containsString(SECRET));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertTrue(restored.isUserInRole(null, "boss"));

        // The credentials are not persisted again.
        byte[] reserialized = serialize(restored);
        assertThat(new String(reserialized, ISO_8859_1), not(containsString(SECRET)));

        // The roles are now persisted, so it is restored again without the credentials.
        SessionAuthentication restoredAgain = deserialize(contextHandler, reserialized);
        assertTrue(restoredAgain.hasUserIdentity());
        assertEquals("foo", restoredAgain.getUserIdentity().getUserPrincipal().getName());
        assertThat(restoredAgain.getUserIdentity().getUserPrincipal(), instanceOf(NamePrincipal.class));
        assertTrue(restoredAgain.isUserInRole(null, "boss"));
        assertTrue(restoredAgain.isUserInRole(null, "worker"));
    }

    @Test
    public void testDefaultConfigurationPasswordNotPersistedRolesRestored() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = newLoginService(securityHandler);

        SessionAuthentication sessionAuth = newSessionAuthentication(contextHandler, login(loginService), SECRET);
        byte[] bytes = serialize(sessionAuth);
        assertThat(new String(bytes, ISO_8859_1), not(containsString(SECRET)));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(NamePrincipal.class));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    /**
     * Credentials that are not a password (for example the OpenID credentials, whose content is
     * already stored in the session by the OpenIdAuthenticator) are persisted, so that the user can
     * be logged in again with them when the session is restored.
     */
    @Test
    public void testNonPasswordCredentialsPersistedByDefault() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = new TestLoginService("SessionAuthTest");
        TokenCredential tokenCredential = new TokenCredential(new Token(TOKEN));
        loginService.putUser("foo", tokenCredential, new String[]{"boss", "worker"});
        securityHandler.setLoginService(loginService);
        securityHandler.setAuthMethod("FORM");

        Token token = new Token(TOKEN);
        UserIdentity user = loginService.login("foo", token, null);
        assertNotNull(user);

        SessionAuthentication sessionAuth = newSessionAuthentication(contextHandler, user, token);
        byte[] bytes = serialize(sessionAuth);
        assertThat(new String(bytes, ISO_8859_1), containsString(TOKEN));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(UserPrincipal.class));
        assertEquals(token, tokenCredential.getLastChecked());
        assertThat(tokenCredential.getLastChecked(), not(sameInstance(token)));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    @Test
    public void testThreeArgConstructorHonoursPersistAuthenticationCredentials() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        TestLoginService loginService = newLoginService(securityHandler);
        securityHandler.setPersistAuthenticationCredentials(true);

        SessionAuthentication sessionAuth = newSessionAuthentication(contextHandler, login(loginService), SECRET);
        byte[] bytes = serialize(sessionAuth);
        assertThat(new String(bytes, ISO_8859_1), containsString(SECRET));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(UserPrincipal.class));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    public static class Token implements Serializable
    {
        private static final long serialVersionUID = 1L;

        private final String _value;

        public Token(String value)
        {
            _value = value;
        }

        @Override
        public boolean equals(Object o)
        {
            return o instanceof Token && Objects.equals(_value, ((Token)o)._value);
        }

        @Override
        public int hashCode()
        {
            return Objects.hashCode(_value);
        }
    }

    public static class TokenCredential extends Credential
    {
        private static final long serialVersionUID = 1L;

        private final Token _token;
        private transient Object _lastChecked;

        public TokenCredential(Token token)
        {
            _token = token;
        }

        @Override
        public boolean check(Object credentials)
        {
            _lastChecked = credentials;
            return _token.equals(credentials);
        }

        public Object getLastChecked()
        {
            return _lastChecked;
        }
    }
}
