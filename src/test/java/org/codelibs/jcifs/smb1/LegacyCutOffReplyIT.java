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
package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import org.codelibs.jcifs.smb.it.env.RequiresBackend;
import org.codelibs.jcifs.smb.it.env.SmbBackend;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * A connection that ends part way through a reply: the legacy classes must fail the call rather than return what did
 * arrive, and work again afterwards.
 *
 * <p>
 * A legacy caller is not woken when its connection ends, so each case waits out the response timeout, which is why the
 * client has a short one.
 * </p>
 */
@RequiresBackend(SmbBackend.SAMBA)
class LegacyCutOffReplyIT extends LegacySambaIT {

    @ParameterizedTest(name = "{0}, {1}")
    @CsvSource({ "randomAccess, defaults", "randomAccess, signed", "stream, defaults", "listing, defaults", "dacl, defaults",
            "shareSecurity, defaults", "write, defaults" })
    @DisplayName("a reply cut off part way fails the call, and the next one works")
    void replyCutOffPartWayFailsTheCall(final String scenario, final String profile) throws Exception {
        runClient(Client.class, profile, List.of("-Djcifs.client.responseTimeout=2500"), scenario, newDirectory());
    }

    /** The legacy client. */
    public static final class Client {

        private static final int SMB_COM_TRANSACTION = 0x25;
        private static final int SMB_COM_READ_ANDX = 0x2E;
        private static final int SMB_COM_WRITE_ANDX = 0x2F;
        private static final int SMB_COM_TRANSACTION2 = 0x32;
        private static final int SMB_COM_NT_TRANSACT = 0xA0;

        /**
         * @param args server, share, user, password, scenario and directory
         */
        public static void main(final String[] args) {
            final int colon = args[0].lastIndexOf(':');
            try (CuttingRelay relay = new CuttingRelay(args[0].substring(0, colon), Integer.parseInt(args[0].substring(colon + 1)))) {
                final String path = "/" + args[1] + "/" + args[5] + "/";
                run("smb1://" + args[0] + path, "smb1://127.0.0.1:" + relay.port() + path,
                        new NtlmPasswordAuthentication("", args[2], args[3]), args[4], relay);
                System.exit(0);
            } catch (final Throwable t) {
                t.printStackTrace();
                System.exit(1);
            }
        }

        /** Files are set up through the server itself, and then used through the relay. */
        private static void run(final String direct, final String relayed, final NtlmPasswordAuthentication auth, final String scenario,
                final CuttingRelay relay) throws Exception {
            final byte[] content = new byte[60_000];
            new Random(42).nextBytes(content);
            write(new SmbFile(direct + "data.bin", auth), content);

            switch (scenario) {
            case "randomAccess" -> {
                // inside the SMB header, inside the parameters of the reply and inside the data
                for (final int cut : new int[] { 10, 50, 1000 }) {
                    final SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(relayed + "data.bin", auth), "r");
                    final byte[] read = new byte[content.length];
                    cutOff(relay, SMB_COM_READ_ANDX, 0, cut, () -> file.readFully(read));
                    // the same object opens the file again on a new connection
                    file.seek(0);
                    file.readFully(read);
                    assertArrayEquals(content, read, "after a cut at " + cut);
                    file.close();
                }
            }
            case "stream" -> {
                final SmbFile file = new SmbFile(relayed + "data.bin", auth);
                try (InputStream in = new SmbFileInputStream(file)) {
                    // the second reply, so that part of the file has been read already
                    cutOff(relay, SMB_COM_READ_ANDX, 1, 1000, in::readAllBytes);
                }
                try (InputStream in = new SmbFileInputStream(file)) {
                    assertArrayEquals(content, in.readAllBytes());
                }
            }
            case "listing" -> {
                for (int i = 0; i < 600; i++) {
                    write(new SmbFile(direct + String.format("entry-%04d", i), auth), new byte[0]);
                }
                final SmbFile directory = new SmbFile(relayed, auth);
                assertEquals(601, directory.list().length);
                // the first reply of the listing and a later one
                for (final int reply : new int[] { 0, 1 }) {
                    cutOff(relay, SMB_COM_TRANSACTION2, reply, 200, directory::list);
                    assertEquals(601, directory.list().length);
                }
            }
            case "dacl" -> {
                final SmbFile file = new SmbFile(relayed + "data.bin", auth);
                cutOff(relay, SMB_COM_NT_TRANSACT, 0, 90, file::getSecurity);
                // the reply that names the accounts, after those of the bind and of opening the policy
                cutOff(relay, SMB_COM_TRANSACTION, 2, 90, () -> file.getSecurity(true));
                final ACE[] aces = file.getSecurity(true);
                assertFalse(Arrays.stream(aces).anyMatch(ace -> ace.getSID().getType() == SID.SID_TYPE_USE_NONE), Arrays.toString(aces));
                assertEquals("testuser1", file.getOwnerUser().getAccountName());
            }
            case "shareSecurity" -> {
                final SmbFile share = new SmbFile(relayed, auth);
                cutOff(relay, SMB_COM_TRANSACTION, 1, 90, () -> share.getShareSecurity(false));
                assertEquals("Everyone", share.getShareSecurity(true)[0].getSID().getAccountName());
            }
            case "write" -> {
                final SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(relayed + "written.bin", auth), "rw");
                cutOff(relay, SMB_COM_WRITE_ANDX, 0, 10, () -> file.write(content));
                final SmbRandomAccessFile again = new SmbRandomAccessFile(new SmbFile(relayed + "written.bin", auth), "rw");
                again.write(content);
                again.close();
                try (InputStream in = new SmbFileInputStream(new SmbFile(direct + "written.bin", auth))) {
                    assertArrayEquals(content, in.readAllBytes());
                }
            }
            default -> throw new IllegalArgumentException(scenario);
            }
        }

        private static void write(final SmbFile file, final byte[] content) throws IOException {
            try (OutputStream out = new SmbFileOutputStream(file)) {
                out.write(content);
            }
        }

        private static void cutOff(final CuttingRelay relay, final int command, final int replies, final int bytes, final Executable call) {
            relay.cut(command, replies, bytes);
            assertThrows(IOException.class, call, "command " + command + " cut after " + bytes + " bytes");
            assertFalse(relay.armed(), "there was no reply " + replies + " to command " + command);
        }
    }

    /**
     * Passes on everything until a chosen reply, of which it passes on the first bytes only and then ends the
     * connection.
     */
    private static final class CuttingRelay implements AutoCloseable {

        private final ServerSocket listener = new ServerSocket(0, 0, InetAddress.getByName("127.0.0.1"));
        private final List<Socket> sockets = Collections.synchronizedList(new ArrayList<>());
        private final String host;
        private final int port;

        private int command = -1;
        private int replies;
        private int bytes;

        CuttingRelay(final String host, final int port) throws IOException {
            this.host = host;
            this.port = port;
            start(() -> {
                while (true) {
                    final Socket client = this.listener.accept();
                    final Socket server = new Socket(this.host, this.port);
                    this.sockets.add(client);
                    this.sockets.add(server);
                    start(() -> client.getInputStream().transferTo(server.getOutputStream()));
                    start(() -> pumpReplies(server, client));
                }
            });
        }

        int port() {
            return this.listener.getLocalPort();
        }

        /**
         * @param cutCommand the command whose reply to cut
         * @param repliesBefore how many replies to it to pass on first
         * @param bytesPassed how much of the reply to pass on, counting the 4 byte session header
         */
        synchronized void cut(final int cutCommand, final int repliesBefore, final int bytesPassed) {
            this.command = cutCommand;
            this.replies = repliesBefore;
            this.bytes = bytesPassed;
        }

        /** Closes every connection. New ones are still served. */
        void drop() throws IOException {
            synchronized (this.sockets) {
                for (final Socket socket : this.sockets) {
                    socket.close();
                }
                this.sockets.clear();
            }
        }

        synchronized boolean armed() {
            return this.command >= 0;
        }

        private synchronized int cutAt(final byte[] message) {
            if ((message[4] & 0xFF) != this.command || this.replies-- > 0) {
                return -1;
            }
            this.command = -1;
            return this.bytes;
        }

        private void pumpReplies(final Socket server, final Socket client) throws IOException {
            final DataInputStream in = new DataInputStream(server.getInputStream());
            final OutputStream out = client.getOutputStream();
            while (true) {
                final int header = in.readInt();
                final byte[] message = new byte[header & 0xFFFFFF];
                in.readFully(message);
                final byte[] frame = new byte[4 + message.length];
                for (int i = 0; i < 4; i++) {
                    frame[i] = (byte) (header >>> 24 - 8 * i);
                }
                System.arraycopy(message, 0, frame, 4, message.length);
                final int cut = cutAt(message);
                if (cut >= 0) {
                    // never the whole reply
                    out.write(frame, 0, Math.min(cut, frame.length - 1));
                    client.shutdownOutput();
                    server.close();
                    return;
                }
                out.write(frame);
            }
        }

        private interface Pump {
            void run() throws IOException;
        }

        private static void start(final Pump pump) {
            final Thread thread = new Thread(() -> {
                try {
                    pump.run();
                } catch (final IOException e) {
                    // the connection ended
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        @Override
        public void close() throws IOException {
            this.listener.close();
            drop();
        }
    }
}
