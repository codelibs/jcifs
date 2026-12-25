/*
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */
package org.codelibs.jcifs.smb.it;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.FileNotifyInformation;
import org.codelibs.jcifs.smb.SmbWatchHandle;
import org.codelibs.jcifs.smb.impl.SMBSignatureValidationException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.DialectMatrix;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;

/**
 * A reply that is not the one the server signed, on a signed session. The relay alters one reply on its way back,
 * so these exercise the whole receive path against a real server's signatures.
 */
class ResponseSignatureIT extends AbstractSmbIT {

    private static final int TIMEOUT_SECONDS = 20;

    private static final long SETTLE_MILLIS = 1500L;

    private String workDirName;

    @AfterEach
    void removeWorkDir() throws Exception {
        if (this.workDirName != null) {
            deleteQuietly(new SmbFile(server().url(server().share(), this.workDirName + "/"), server().context()));
        }
    }

    private CIFSContext context(final DialectVersion dialect) throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", dialect.name());
        props.setProperty("jcifs.client.maxVersion", dialect.name());
        props.setProperty("jcifs.client.signingEnforced", "true");
        return server().context(props);
    }

    /** Creates the working directory and a file in it, and returns the directory's URL through the relay. */
    private String prepare(final TcpRelay relay) throws Exception {
        this.workDirName = "it-" + UUID.randomUUID();
        try (SmbFile dir = new SmbFile(server().url(server().share(), this.workDirName + "/"), server().context())) {
            dir.mkdirs();
            writeFile(dir, "data.txt", "signed content");
        }
        return "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/" + this.workDirName + "/";
    }

    @DialectMatrix
    @DisplayName("an altered reply to a compound request fails the call, which is not sent again")
    void alteredReplyFailsTheCall(final DialectVersion dialect) throws Exception {
        final CIFSContext context = context(dialect);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String base = prepare(relay);
            try (SmbFile file = new SmbFile(base + "data.txt", context)) {
                assertTrue(file.exists());
            }

            // Only one reply is altered, so a request sent again would succeed
            relay.corruptNextReply();
            try (SmbFile file = new SmbFile(base + "data.txt", context)) {
                assertThrows(SMBSignatureValidationException.class, file::exists);
            }

            try (SmbFile file = new SmbFile(base + "data.txt", context)) {
                assertTrue(file.exists(), "the context should be usable again on a new connection");
            }
        }
    }

    @DialectMatrix
    @DisplayName("altered file contents are not handed to the reader")
    void alteredReadFails(final DialectVersion dialect) throws Exception {
        final CIFSContext context = context(dialect);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String base = prepare(relay);
            try (SmbFile file = new SmbFile(base + "data.txt", context); InputStream in = file.getInputStream()) {
                relay.corruptNextReply();
                assertThrows(SMBSignatureValidationException.class, () -> in.read(new byte[64]));
            }
        }
    }

    @DialectMatrix
    @DisplayName("an altered final asynchronous reply fails the watch")
    void alteredAsyncReplyFailsTheWatch(final DialectVersion dialect) throws Exception {
        final CIFSContext context = context(dialect);
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        boolean failedAsExpected = false;
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String base = prepare(relay);
            try (SmbFile dir = new SmbFile(base, context);
                    SmbWatchHandle handle = dir.watch(FileNotifyInformation.FILE_NOTIFY_CHANGE_FILE_NAME, false)) {
                final Future<?> watching = executor.submit(handle::watch);
                Thread.sleep(SETTLE_MILLIS);
                relay.corruptNextReply();
                try (SmbFile direct = new SmbFile(server().url(server().share(), this.workDirName + "/"), server().context())) {
                    writeFile(direct, "created.txt", "payload");
                }

                final ExecutionException e = assertThrows(ExecutionException.class, () -> watching.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
                assertInstanceOf(SMBSignatureValidationException.class, e.getCause());
                failedAsExpected = true;
            } catch (final org.codelibs.jcifs.smb.CIFSException e) {
                // closing the handle of a connection that has been dropped may itself fail
            }
        } finally {
            executor.shutdownNow();
        }
        assertTrue(failedAsExpected, "the watch never got as far as the altered reply");
    }
}
