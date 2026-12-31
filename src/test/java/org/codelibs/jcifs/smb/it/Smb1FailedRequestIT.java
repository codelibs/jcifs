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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.List;
import java.util.Collections;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import org.codelibs.jcifs.smb.impl.NtlmPasswordAuthenticator;
import org.codelibs.jcifs.smb.util.Encdec;
import java.util.concurrent.atomic.AtomicBoolean;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.CIFSException;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.codelibs.jcifs.smb.it.env.SmbServerResolver;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/**
 * SMB1 requests that end some other way than with their reply: the caller stops waiting while the reply is still
 * arriving, or the connection goes away underneath it.
 *
 * <p>
 * The shared server does not normally accept SMB1, so this class starts its own server from the same image.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class Smb1FailedRequestIT extends AbstractSmbIT {

    /** Past the session header and the SMB1 header, so the client already knows whose reply it is reading. */
    private static final int LEAD_BYTES = 40;

    private static GenericContainer<?> samba;

    @BeforeAll
    static void startServer() throws IOException {
        if (!DockerClientFactory.instance().isDockerAvailable()) {
            assertFalse(SmbServerResolver.required(), "no Docker daemon is available to start the SMB1 server");
            Assumptions.abort("no Docker daemon is available to start the SMB1 server");
        }
        final Path context = Path.of("build_helpers", "samba");
        final String base = Files.readString(context.resolve("smb.conf"));
        final String conf = replace(replace(base, "server min protocol = SMB2_02", "server min protocol = NT1"),
                "server max protocol = SMB3_11", "server max protocol = NT1");
        samba = new GenericContainer<>(new ImageFromDockerfile("jcifs-it-samba:test", false).withFileFromPath(".", context))
                .withExposedPorts(445)
                .withCopyToContainer(Transferable.of(conf), "/etc/samba/smb.conf")
                .waitingFor(Wait.forListeningPort().withStartupTimeout(Duration.ofMinutes(3)));
        samba.start();
    }

    private static String replace(final String text, final String from, final String to) {
        assertTrue(text.contains(from), "smb.conf no longer contains: " + from);
        return text.replace(from, to);
    }

    @AfterAll
    static void stopServer() {
        if (samba != null) {
            samba.stop();
        }
    }

    @Test
    @DisplayName("a listing interrupted while its reply arrives does not drop the connection")
    void interruptedListingKeepsTheConnection() throws Exception {
        final CIFSContext context = smb1Context();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            final SmbFile share = new SmbFile(url, context);
            writeFile(share, "smb1-listed.txt", "listed");
            try (SmbRandomAccessFile other = new SmbRandomAccessFile(new SmbFile(url + "smb1-listed.txt", context), "r")) {
                assertTrue(share.list().length > 0, "the share should not be empty");
                final int connections = relay.acceptedConnections();

                relay.holdRepliesAfter(LEAD_BYTES);
                final AtomicReference<Throwable> failure = new AtomicReference<>();
                final Thread worker = new Thread(() -> {
                    try {
                        new SmbFile(url, context).list();
                    } catch (final Throwable t) {
                        failure.set(t);
                    }
                }, "interrupted-listing");
                worker.setDaemon(true);
                worker.start();
                awaitReplyBeingRead();
                worker.interrupt();
                worker.join(TimeUnit.SECONDS.toMillis(5));
                assertFalse(worker.isAlive(), () -> "still waiting after the interrupt, at " + Arrays.toString(worker.getStackTrace()));
                assertNotNull(failure.get(), "the interrupted listing should have failed");
                relay.releaseReplies();

                assertEquals('l', other.readByte(), "another open file on the connection");
                assertTrue(share.list().length > 0, "a listing after the interrupted one");
                assertEquals(connections, relay.acceptedConnections(), "the client had to reconnect");
            }
        }
    }

    @Test
    @DisplayName("altered file contents are not handed to the reader")
    void alteredReadFails() throws Exception {
        // closing the file of a connection that has been dropped may fail, which must not hide that nothing was tried
        boolean tried = false;
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/smb1-signed.bin";
            try (SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(url, smb1Context()), "rw")) {
                file.write(abandonedReadContent());
                file.seek(0);
                final byte[] buffer = new byte[ABANDONED_READ_BYTES];
                relay.corruptNextReply();
                assertThrows(IOException.class, () -> file.readFully(buffer));
                assertArrayEquals(new byte[ABANDONED_READ_BYTES], buffer, "nothing of an altered reply may reach the reader");
                tried = true;
            } catch (final CIFSException e) {
                if (!tried) {
                    throw e;
                }
            }
        }
    }

    @Test
    @DisplayName("an altered reply fails the call")
    void alteredReplyFailsTheCall() throws Exception {
        final CIFSContext context = smb1Context();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            try (SmbFile share = new SmbFile(url, context)) {
                assertTrue(share.exists());
                relay.corruptNextReply();
                assertThrows(CIFSException.class, share::list);
                assertNotNull(share.list(), "the context should be usable after an altered reply");
            }
        }
    }

    @Test
    @DisplayName("an interrupted read writes nothing into the caller's array once it has thrown")
    void interruptedReadLeavesTheArrayAlone() throws Exception {
        final CIFSContext context = smb1Context();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/smb1-read.bin";
            try (SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(url, context), "rw")) {
                file.write(abandonedReadContent());
                assertAbandonedReadLeavesTheArrayAlone(relay, file, () -> new SmbFile(url, context).length());
            }
        }
    }

    @Test
    @DisplayName("a listing learns at once that its connection is gone")
    void droppedListingIsSentAgain() throws Exception {
        sentAgainAfterDrop(url -> context -> new SmbFile(url, context).list());
    }

    /** Not a transaction: the response that is sent for the second time must not remember the first. */
    @Test
    @DisplayName("an open whose connection is gone goes through when it is sent again")
    void droppedOpenIsSentAgain() throws Exception {
        sentAgainAfterDrop(url -> context -> {
            try (SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(url + "smb1-dropped.txt", context), "r")) {
                return file.readByte();
            }
        });
    }

    /** A file ID belongs to the connection it was opened on, so a request naming one must not be sent on another. */
    @Test
    @DisplayName("a copy cut off while the times are set does not send its file ID again")
    void cutCopyDoesNotResendItsFileId() throws Exception {
        final CIFSContext context = smb1Context();
        final AtomicInteger sent = new AtomicInteger();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            relay.inspectMessages((fromServer, message) -> {
                // a TRANSACTION2 request whose setup word is SET_FILE_INFORMATION
                if (!fromServer && message.length > 62 && message[4] == 0x32 && message[61] == 0x08 && message[62] == 0
                        && sent.incrementAndGet() == 1) {
                    relay.dropConnections();
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            writeFile(new SmbFile(url, context), "smb1-copy-source.txt", "copied");

            assertThrows(CIFSException.class,
                    () -> new SmbFile(url + "smb1-copy-source.txt", context).copyTo(new SmbFile(url + "smb1-copy.txt", context)));
            assertEquals(1, sent.get(), "requests naming the file ID");
        }
    }

    /** Without the NT SMBs, which a server may not offer, other requests name the file ID. */
    @Test
    @DisplayName("a write without the NT SMBs cut off by a drop does not send its file ID again")
    void cutWriteWithoutNtSmbsDoesNotResendItsFileId() throws Exception {
        final CIFSContext context = contextWithoutNtSmbs();
        final AtomicInteger sent = new AtomicInteger();
        final AtomicBoolean armed = new AtomicBoolean();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            relay.inspectMessages((fromServer, message) -> {
                // SMB_COM_WRITE
                if (armed.get() && !fromServer && message[4] == 0x0B && sent.incrementAndGet() == 1) {
                    relay.dropConnections();
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/smb1-write.txt";
            try (OutputStream out = new SmbFile(url, context).getOutputStream()) {
                armed.set(true);
                assertThrows(IOException.class, () -> out.write('x'));
                assertEquals(1, sent.get(), "requests naming the file ID");
            }
        }
    }

    @Test
    @DisplayName("a seek cut off by a drop does not send its file ID again")
    void cutSeekDoesNotResendItsFileId() throws Exception {
        final CIFSContext context = contextWithoutNtSmbs();
        final List<Integer> fids = new CopyOnWriteArrayList<>();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            relay.inspectMessages((fromServer, message) -> {
                // SMB_COM_SEEK, which follows an open; its first parameter word is the file ID
                if (!fromServer && message[4] == 0x12) {
                    fids.add(message[33] & 0xFF | (message[34] & 0xFF) << 8);
                    if (fids.size() == 1) {
                        relay.dropConnections();
                    }
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/smb1-seek.txt";
            try (OutputStream out = new SmbFile(url, context).getOutputStream()) {
                out.write('x');
            }

            assertEquals(1, Collections.frequency(fids, fids.get(0)), "requests naming the dropped file ID, of " + fids);
        }
    }

    /** Drops the connection under a request waiting for its reply, which should then go through on a new one. */
    private void sentAgainAfterDrop(final Function<String, Request> request) throws Exception {
        final CIFSContext context = smb1Context();
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            final SmbFile share = new SmbFile(url, context);
            writeFile(share, "smb1-dropped.txt", "listed");
            assertTrue(share.list().length > 0, "the share should not be empty");
            final int connections = relay.acceptedConnections();

            relay.holdReplies();
            final AtomicReference<Throwable> failure = new AtomicReference<>();
            final Thread worker = new Thread(() -> {
                try {
                    request.apply(url).send(context);
                } catch (final Throwable t) {
                    failure.set(t);
                }
            }, "dropped-request");
            worker.setDaemon(true);
            worker.start();
            awaitWaiting(worker);
            relay.dropConnections();
            relay.releaseReplies();

            // well inside the response timeout, which is all that would end a wait that missed the failure
            worker.join(TimeUnit.SECONDS.toMillis(10));
            assertFalse(worker.isAlive(), "the request was still waiting for a reply on a connection that is gone");
            assertNull(failure.get(), "the request should have gone through on a new connection");
            assertTrue(relay.acceptedConnections() > connections, "the request did not go out again");
        }
    }

    @FunctionalInterface
    private interface Request {
        Object send(CIFSContext context) throws Exception;
    }

    @Test
    @DisplayName("an altered login reply does not pass for one of a login that goes on")
    void alteredLoginReplyDoesNotPassForAContinuation() throws Exception {
        final CIFSContext first = smb1Context();
        final CIFSContext second = first
                .withCredentials(new NtlmPasswordAuthenticator(server().domain(), SmbServerResolver.secondaryUser(), server().password()));
        final AtomicBoolean armed = new AtomicBoolean();
        // closing may fail after an altered reply, which must not hide that nothing was tried
        boolean tried = false;
        try (TcpRelay relay = TcpRelay.to(samba.getHost(), samba.getMappedPort(445))) {
            relay.inspectMessages((reply, message) -> {
                // a successful SMB_COM_SESSION_SETUP_ANDX reply, told to ask for more processing
                if (reply && message[4] == 0x73 && Encdec.dec_uint32le(message, 5) == 0 && armed.compareAndSet(true, false)) {
                    Encdec.enc_uint32le(0xC0000016, message, 5);
                }
            });
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/";
            try (SmbFile share = new SmbFile(url, first)) {
                assertTrue(share.list().length >= 0, "the first login, which brings the signing key");
                armed.set(true);
                try (SmbFile other = new SmbFile(url, second)) {
                    assertThrows(IOException.class, other::list);
                }
                assertFalse(armed.get(), "the reply to the second login should have been altered");
                assertEquals(1, relay.acceptedConnections(), "both logins use one connection");
                tried = true;
            } catch (final CIFSException e) {
                if (!tried) {
                    throw e;
                }
            }
        }
    }

    private static CIFSContext smb1Context() throws CIFSException {
        return server().context(smb1Properties());
    }

    private static CIFSContext contextWithoutNtSmbs() throws CIFSException {
        final Properties props = smb1Properties();
        props.setProperty("jcifs.client.useNTSmbs", "false");
        return server().context(props);
    }

    private static Properties smb1Properties() {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.minVersion", "SMB1");
        props.setProperty("jcifs.client.maxVersion", "SMB1");
        props.setProperty("jcifs.client.responseTimeout", "30000");
        return props;
    }

}
