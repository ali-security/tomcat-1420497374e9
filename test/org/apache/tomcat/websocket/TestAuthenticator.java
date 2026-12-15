/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.HexUtils;

/**
 * Tests for the websocket client {@link Authenticator}. Covers the security fix
 * for CVE-2026-42498 (the request method is now incorporated into the digest)
 * as well as the requirement that the fix is backwards compatible with existing
 * {@link Authenticator} implementations.
 */
public class TestAuthenticator {

    private static final String USER = "user";
    private static final String PASSWORD = "password";
    private static final String REALM = "test";
    private static final String NONCE = "abc123";

    /**
     * A third-party {@link Authenticator} that only implements the original
     * five argument {@code getAuthorization} method. It must continue to work
     * unchanged - in particular it must not be forced to implement the newer
     * method aware variant, and the container must be able to invoke it through
     * that newer method.
     */
    private static class LegacyAuthenticator extends Authenticator {

        @Override
        public String getAuthorization(String requestUri, String authenticateHeader, String userName,
                String userPassword, String userRealm) throws AuthenticationException {
            return "legacy " + requestUri;
        }

        @Override
        public String getSchemeName() {
            return "legacy";
        }
    }

    @Test
    public void testLegacyAuthenticatorViaNewMethod() throws Exception {
        Authenticator auth = new LegacyAuthenticator();
        Assert.assertEquals("legacy /path",
                auth.getAuthorization("GET", "/path", "Legacy realm=\"test\"", USER, PASSWORD, null));
    }

    @Test
    public void testBasicAuthenticatorIgnoresMethod() throws Exception {
        Authenticator auth = new BasicAuthenticator();
        String challenge = "Basic realm=\"test\"";
        String viaNew = auth.getAuthorization("CONNECT", "/path", challenge, USER, PASSWORD, null);
        String viaOld = auth.getAuthorization("/path", challenge, USER, PASSWORD, null);
        // Basic authentication does not depend on the request method
        Assert.assertEquals(viaOld, viaNew);
        Assert.assertTrue(viaNew.contains("Basic "));
    }

    @Test
    public void testDigestAuthenticatorUsesConnectMethod() throws Exception {
        String challenge = "Digest realm=\"" + REALM + "\",nonce=\"" + NONCE + "\",qop=\"auth\"";
        String uri = "example.org:443";
        String header = new DigestAuthenticator().getAuthorization("CONNECT", uri, challenge, USER, PASSWORD,
                null);
        Assert.assertTrue(header.startsWith("Digest "));
        Assert.assertTrue(header.contains("uri=\"" + uri + "\""));

        String cnonce = extract(header, "cnonce=\"([^\"]*)\"");
        String nc = extract(header, "nc=([0-9A-F]{8})");
        String response = extract(header, "response=\"([^\"]*)\"");

        String ha1 = md5(USER + ":" + REALM + ":" + PASSWORD);
        String expected = md5(ha1 + ":" + NONCE + ":" + nc + ":" + cnonce + ":auth:" + md5("CONNECT:" + uri));
        String wrongMethod = md5(ha1 + ":" + NONCE + ":" + nc + ":" + cnonce + ":auth:" + md5("GET:" + uri));

        // Pre-fix the digest was always calculated with GET
        Assert.assertNotEquals(wrongMethod, response);
        Assert.assertEquals(expected, response);
    }

    @Test
    public void testDigestAuthenticatorLegacyMethodUsesGet() throws Exception {
        String challenge = "Digest realm=\"" + REALM + "\",nonce=\"" + NONCE + "\",qop=\"auth\"";
        String header = new DigestAuthenticator().getAuthorization("/path", challenge, USER, PASSWORD, null);

        String cnonce = extract(header, "cnonce=\"([^\"]*)\"");
        String nc = extract(header, "nc=([0-9A-F]{8})");
        String response = extract(header, "response=\"([^\"]*)\"");

        String ha1 = md5(USER + ":" + REALM + ":" + PASSWORD);
        Assert.assertEquals(md5(ha1 + ":" + NONCE + ":" + nc + ":" + cnonce + ":auth:" + md5("GET:/path")),
                response);
    }

    @Test
    public void testDigestAuthenticatorOmitsNullOpaque() throws Exception {
        Authenticator auth = new DigestAuthenticator();
        // No opaque in the challenge: the generated header must omit the opaque
        // field rather than emitting the literal string "null".
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        String header = auth.getAuthorization("GET", "/path", challenge, USER, PASSWORD, null);
        Assert.assertFalse(header.contains("opaque"));
    }


    private static String extract(String header, String regex) {
        Matcher m = Pattern.compile(regex).matcher(header);
        Assert.assertTrue(header, m.find());
        return m.group(1);
    }


    private static String md5(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
