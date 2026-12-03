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

package org.eclipse.jetty.security.authentication;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.security.Principal;
import java.util.LinkedHashSet;
import java.util.Set;
import javax.security.auth.Subject;

import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionActivationListener;
import jakarta.servlet.http.HttpSessionBindingListener;
import jakarta.servlet.http.HttpSessionEvent;
import org.eclipse.jetty.security.AbstractUserAuthentication;
import org.eclipse.jetty.security.Authenticator;
import org.eclipse.jetty.security.ConstraintAware;
import org.eclipse.jetty.security.DefaultUserIdentity;
import org.eclipse.jetty.security.IdentityService;
import org.eclipse.jetty.security.LoginService;
import org.eclipse.jetty.security.NamePrincipal;
import org.eclipse.jetty.security.RolePrincipal;
import org.eclipse.jetty.security.SecurityHandler;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.util.security.Credential;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * SessionAuthentication
 *
 * When a user has been successfully authenticated with some types
 * of Authenticator, the Authenticator stashes a SessionAuthentication
 * into an HttpSession to remember that the user is authenticated.
 */
public class SessionAuthentication extends AbstractUserAuthentication
    implements Serializable, HttpSessionActivationListener, HttpSessionBindingListener
{
    private static final Logger LOG = LoggerFactory.getLogger(SessionAuthentication.class);

    private static final long serialVersionUID = -4643200685888258706L;

    public static final String __J_AUTHENTICATED = "org.eclipse.jetty.security.UserIdentity";

    private transient HttpSession _session;
    private transient boolean _persistAuthenticationCredentials;
    private final String _name;
    private final Object _credentials;
    private final String[] _roles;

    public SessionAuthentication(String method, UserIdentity userIdentity, Object credentials)
    {
        this(method, userIdentity, credentials, isPersistAuthenticationCredentials(SecurityHandler.getCurrentSecurityHandler()));
    }

    /**
     * @param method the authentication method
     * @param userIdentity the authenticated user identity
     * @param credentials the credentials used to authenticate the user
     * @param serializeCredentials true if the credentials should be persisted (in cleartext)
     * when this SessionAuthentication is serialized
     */
    public SessionAuthentication(String method, UserIdentity userIdentity, Object credentials, boolean serializeCredentials)
    {
        super(method, userIdentity);
        _name = userIdentity.getUserPrincipal().getName();
        _roles = getRoles(userIdentity);
        _credentials = credentials;
        _persistAuthenticationCredentials = serializeCredentials;
    }

    @Override
    public UserIdentity getUserIdentity()
    {
        if (_userIdentity == null)
            throw new IllegalStateException("!UserIdentity");
        return super.getUserIdentity();
    }

    /**
     * @return true if this SessionAuthentication has a {@link UserIdentity}. A deserialized
     * SessionAuthentication that could not be restored has no UserIdentity and is not valid.
     */
    public boolean hasUserIdentity()
    {
        return _userIdentity != null;
    }

    private void readObject(ObjectInputStream stream)
        throws IOException, ClassNotFoundException
    {
        stream.defaultReadObject();

        SecurityHandler securityHandler = SecurityHandler.getCurrentSecurityHandler();
        if (securityHandler == null)
        {
            if (LOG.isDebugEnabled())
                LOG.debug("!SecurityHandler");
            return;
        }

        LoginService loginService;
        Authenticator authenticator = securityHandler.getAuthenticator();
        if (authenticator instanceof LoginAuthenticator)
            loginService = ((LoginAuthenticator)authenticator).getLoginService();
        else
            loginService = securityHandler.getLoginService();
        if (loginService == null)
            loginService = securityHandler.getLoginService();
        _persistAuthenticationCredentials = isPersistAuthenticationCredentials(securityHandler);

        // If _persistAuthenticationCredentials is true we must always try to re-login with the LoginService.
        // If _credentials is not null, they were persisted with the session and are used to re-login.
        // If _roles is null, it is an old SessionAuthentication, and we should re-login with the LoginService.
        if (_persistAuthenticationCredentials || _credentials != null || _roles == null)
        {
            if (loginService == null)
            {
                if (LOG.isDebugEnabled())
                    LOG.debug("!LoginService");
                return;
            }

            _userIdentity = loginService.login(_name, _credentials, null);
            if (LOG.isDebugEnabled())
                LOG.debug("Deserialized and relogged in {}", this);
        }
        else
        {
            IdentityService identityService = (loginService == null) ? securityHandler.getIdentityService() : loginService.getIdentityService();
            if (identityService == null)
                identityService = securityHandler.getIdentityService();
            if (identityService == null)
            {
                if (LOG.isDebugEnabled())
                    LOG.debug("!IdentityService");
                return;
            }

            Subject subject = new Subject();
            NamePrincipal principal = new NamePrincipal(_name);
            subject.getPrincipals().add(principal);
            for (String role : _roles)
            {
                if (role != null)
                    subject.getPrincipals().add(new RolePrincipal(role));
            }
            subject.setReadOnly();

            _userIdentity = identityService.newUserIdentity(subject, principal, _roles.clone());
            if (LOG.isDebugEnabled())
                LOG.debug("Deserialized {}", this);
        }
    }

    private void writeObject(ObjectOutputStream out) throws IOException
    {
        ObjectOutputStream.PutField fields = out.putFields();
        fields.put("_name", _name);
        // Password credentials are only persisted if explicitly configured. Other credentials (for example
        // OpenID credentials, whose content is already stored in the session) are needed to re-login.
        fields.put("_credentials", (_persistAuthenticationCredentials || !isPasswordCredential(_credentials)) ? _credentials : null);
        String[] roles = _roles;
        // A legacy SessionAuthentication restored by re-login has no roles, so obtain them from the UserIdentity.
        if (roles == null && _userIdentity != null)
            roles = getRoles(_userIdentity);
        fields.put("_roles", roles);
        out.writeFields();
    }

    private static boolean isPersistAuthenticationCredentials(SecurityHandler securityHandler)
    {
        if (securityHandler == null)
            return false;
        Authenticator authenticator = securityHandler.getAuthenticator();
        if (authenticator instanceof LoginAuthenticator)
            return ((LoginAuthenticator)authenticator).isPersistAuthenticationCredentials();
        return securityHandler.isPersistAuthenticationCredentials();
    }

    private static boolean isPasswordCredential(Object credentials)
    {
        return credentials instanceof String || credentials instanceof char[] || credentials instanceof Credential;
    }

    /**
     * Get the roles of a {@link UserIdentity}, so that the user identity can be
     * restored from a persisted session without the credentials of the user.
     *
     * @param userIdentity the user identity
     * @return the roles of the user identity
     */
    private static String[] getRoles(UserIdentity userIdentity)
    {
        if (userIdentity instanceof DefaultUserIdentity)
            return ((DefaultUserIdentity)userIdentity).getRoles();

        Set<String> roles = new LinkedHashSet<>();

        // Extract any RolePrincipal names from the Subject.
        Subject subject = userIdentity.getSubject();
        if (subject != null)
        {
            for (Principal principal : subject.getPrincipals())
            {
                if (principal instanceof RolePrincipal && userIdentity.isUserInRole(principal.getName(), null))
                    roles.add(principal.getName());
            }
        }

        // Run through the list of roles known by the SecurityHandler and verify with isUserInRole.
        SecurityHandler securityHandler = SecurityHandler.getCurrentSecurityHandler();
        if (securityHandler instanceof ConstraintAware)
        {
            Set<String> knownRoles = ((ConstraintAware)securityHandler).getRoles();
            if (knownRoles != null)
            {
                for (String role : knownRoles)
                {
                    if (role != null && userIdentity.isUserInRole(role, null))
                        roles.add(role);
                }
            }
        }

        return roles.toArray(new String[0]);
    }

    @Override
    public String toString()
    {
        return String.format("%s@%x{%s,%s}", this.getClass().getSimpleName(), hashCode(), _session == null ? "-" : _session.getId(), _userIdentity);
    }

    @Override
    public void sessionWillPassivate(HttpSessionEvent se)
    {
    }

    @Override
    public void sessionDidActivate(HttpSessionEvent se)
    {
        if (_session == null)
        {
            _session = se.getSession();
        }
    }
}
