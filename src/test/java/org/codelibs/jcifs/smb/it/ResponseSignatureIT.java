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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.DialectVersion;
import org.codelibs.jcifs.smb.FileNotifyInformation;
import org.codelibs.jcifs.smb.SmbWatchHandle;
import org.codelibs.jcifs.smb.impl.SMBSignatureValidationException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.it.env.DialectMatrix;
import org.codelibs.jcifs.smb.it.env.RequiresDialect;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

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

    private static final int SMB2_CREATE = 0x05;
    private static final int SMB2_READ = 0x08;
    private static final int SMB2_WRITE = 0x09;
    private static final int SMB2_QUERY_DIRECTORY = 0x0E;
    private static final int SMB2_QUERY_INFO = 0x10;
    private static final int SMB2_SET_INFO = 0x11;

    private static final int STATUS_PENDING = 0x103;

    /** One kind of request against a file that is there. */
    private interface Request {
        void send(SmbFile directory, SmbFile file) throws Exception;
    }

    @DialectMatrix
    @DisplayName("an altered reply fails whichever kind of request it answers, and the next one works")
    void alteredReplyFailsEveryKindOfRequest(final DialectVersion dialect) throws Exception {
        final CIFSContext context = context(dialect);
        final Map<String, Request> requests = new LinkedHashMap<>();
        final Map<String, Integer> replies = new LinkedHashMap<>();
        requests.put("length", (directory, file) -> file.length());
        replies.put("length", SMB2_CREATE);
        requests.put("list", (directory, file) -> directory.list());
        replies.put("list", SMB2_QUERY_DIRECTORY);
        requests.put("read", (directory, file) -> {
            try (InputStream in = file.getInputStream()) {
                in.readAllBytes();
            }
        });
        replies.put("read", SMB2_READ);
        requests.put("write", (directory, file) -> {
            try (OutputStream out = file.getOutputStream()) {
                out.write(1);
            }
        });
        replies.put("write", SMB2_WRITE);
        requests.put("security", (directory, file) -> file.getSecurity());
        replies.put("security", SMB2_QUERY_INFO);
        requests.put("free space", (directory, file) -> directory.getDiskFreeSpace());
        replies.put("free space", SMB2_QUERY_INFO);
        requests.put("set time", (directory, file) -> file.setLastModified(1_000_000_000_000L));
        replies.put("set time", SMB2_SET_INFO);
        requests.put("delete", (directory, file) -> file.delete());
        replies.put("delete", SMB2_CREATE);
        final AtomicInteger command = new AtomicInteger(-1);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> {
                if (fromServer) {
                    alterSignature(message, command);
                }
            });
            final String base = prepare(relay);
            for (final Map.Entry<String, Request> request : requests.entrySet()) {
                try (SmbFile directory = new SmbFile(base, context); SmbFile file = new SmbFile(base + "data.txt", context)) {
                    // connected and signed in, so that the altered reply is one that belongs to the request
                    assertTrue(directory.exists(), request.getKey());
                    if ("delete".equals(request.getKey())) {
                        // with the attributes known, the deletion itself is all that is left to send
                        assertTrue(file.exists(), request.getKey());
                    }

                    command.set(replies.get(request.getKey()));
                    assertThrows(SMBSignatureValidationException.class, () -> request.getValue().send(directory, file), request.getKey());
                    assertEquals(-1, command.get(), "no reply was altered: " + request.getKey());
                }
                try (SmbFile directory = new SmbFile(base, context)) {
                    assertTrue(directory.exists(), "after " + request.getKey());
                }
            }
        }
    }

    /** Flips a bit in the signature of the next reply to the given command, which may be one part of a compound reply. */
    private static void alterSignature(final byte[] message, final AtomicInteger command) {
        final ByteBuffer reply = ByteBuffer.wrap(message).order(ByteOrder.LITTLE_ENDIAN);
        int part = 0;
        int next;
        do {
            next = reply.getInt(part + 20);
            // an interim reply is not signed, and the answer is still to come
            if (reply.getInt(part + 8) != STATUS_PENDING && command.compareAndSet(reply.getShort(part + 12), -1)) {
                message[part + 48] ^= 1;
                return;
            }
            part += next;
        } while (next != 0);
    }

    @DialectMatrix
    @DisplayName("a late reply to an interrupted request is checked like any other")
    void lateReplyToAnInterruptedRequestIsChecked(final DialectVersion dialect) throws Exception {
        final CIFSContext context = context(dialect);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String base = prepare(relay);
            for (final boolean altered : new boolean[] { false, true }) {
                try (SmbFile file = new SmbFile(base + "data.txt", context)) {
                    assertEquals(14, file.length());
                }
                final int connections = relay.acceptedConnections();

                relay.holdReplies();
                interruptWhileWaiting(() -> {
                    try (SmbFile file = new SmbFile(base + "data.txt", context)) {
                        return file.length();
                    }
                });
                if (altered) {
                    relay.corruptNextReply();
                }
                relay.releaseReplies();
                if (altered) {
                    // the connection the altered reply came in on cannot be trusted any more
                    final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
                    while (relay.openConnections() > 0) {
                        assertTrue(System.nanoTime() < deadline, "the client kept the connection");
                        Thread.sleep(10);
                    }
                }

                try (SmbFile file = new SmbFile(base + "data.txt", context)) {
                    assertEquals(14, file.length());
                }
                assertEquals(altered ? connections + 1 : connections, relay.acceptedConnections(), "altered=" + altered);
            }
        }
    }

    private static final int SMB2_FLAGS_SIGNED = 0x08;

    /** Samba 3.6 before 3.6.13 does this (Samba bug 9585), which the relay does here to the server's compound replies. */
    @Test
    @RequiresDialect(DialectVersion.SMB202)
    @DisplayName("a server that signs only the last reply of a compound can be used over SMB 2.0.2")
    void serverThatSignsOnlyTheLastReplyCanBeUsed() throws Exception {
        final CIFSContext context = context(DialectVersion.SMB202);
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            relay.inspectMessages((fromServer, message) -> {
                if (fromServer && (message[0] & 0xFF) == 0xFE) {
                    signOnlyTheLastReply(message);
                }
            });
            final String base = prepare(relay);
            try (SmbFile directory = new SmbFile(base, context); SmbFile file = new SmbFile(base + "data.txt", context)) {
                assertTrue(file.exists());
                assertEquals(14, file.length());
                assertArrayEquals(new String[] { "data.txt" }, directory.list());
                file.delete();
                assertFalse(file.exists());
            }
        }
    }

    private static void signOnlyTheLastReply(final byte[] message) {
        final ByteBuffer reply = ByteBuffer.wrap(message).order(ByteOrder.LITTLE_ENDIAN);
        for (int part = 0, next; (next = reply.getInt(part + 20)) != 0; part += next) {
            reply.putInt(part + 16, reply.getInt(part + 16) & ~SMB2_FLAGS_SIGNED);
            Arrays.fill(message, part + 48, part + 64, (byte) 0);
        }
    }
}
