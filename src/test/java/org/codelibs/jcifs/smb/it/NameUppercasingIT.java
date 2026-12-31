/*
 * © 2026 CodeLibs, Inc.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */
package org.codelibs.jcifs.smb.it;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Properties;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.SmbAuthException;
import org.codelibs.jcifs.smb.impl.SmbException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Names the client has to uppercase the way the server does, or the server refuses them.
 */
class NameUppercasingIT extends AbstractSmbIT {

    private void list(final CIFSContext context, final String share) throws Exception {
        try (SmbFile root = new SmbFile(server().url(share), context)) {
            root.list();
        }
    }

    @Test
    @DisplayName("a user name with a sharp s, a dotless i and a micro sign logs on")
    void userNameLogsOn() {
        assertDoesNotThrow(() -> list(server().context("u\u00df\u0131\u00b5", server().password()), "users"));
    }

    // Windows leaves the final sigma alone and Samba does not; the client tells them apart by their NTLM challenge
    @Test
    @DisplayName("a user name with a Greek final sigma logs on")
    void finalSigmaLogsOn() {
        assertDoesNotThrow(() -> list(server().context("u\u03c2", server().password()), "users"));
    }

    @Test
    @RequiresBackend(SmbBackend.SAMBA)
    @DisplayName("Samba refuses the logon when the final sigma is set to be kept")
    void keptFinalSigmaIsRefusedBySamba() {
        assertThrows(SmbAuthException.class, () -> logOnWithFinalSigma(false));
    }

    @Test
    @RequiresBackend(SmbBackend.WINDOWS)
    @DisplayName("Windows refuses the logon when the final sigma is set to be uppercased")
    void uppercasedFinalSigmaIsRefusedByWindows() {
        assertThrows(SmbAuthException.class, () -> logOnWithFinalSigma(true));
    }

    private void logOnWithFinalSigma(final boolean uppercase) throws Exception {
        final Properties overrides = new Properties();
        overrides.setProperty("jcifs.client.uppercaseFinalSigma", Boolean.toString(uppercase));
        list(server().context("u\u03c2", server().password(), overrides), "users");
    }

    @Test
    @DisplayName("share names with a sharp s and a final sigma connect")
    void shareNameConnects() {
        assertDoesNotThrow(() -> list(server().context(), "stra\u00dfe"));
        assertDoesNotThrow(() -> list(server().context(), "\u03bf\u03b4\u03bf\u03c2"));
    }

    @Test
    @DisplayName("a share is not served by the connection of a name the server tells apart")
    void lookAlikeShareNameIsNotReused() throws Exception {
        final CIFSContext context = server().context();

        // Java takes the long s for an S, the server does not: the first share does not exist
        assertThrows(SmbException.class, () -> list(context, "u\u017fers"));
        assertDoesNotThrow(() -> list(context, "users"));
    }
}
