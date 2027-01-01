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

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.impl.SmbFile;
import org.codelibs.jcifs.smb.impl.SmbRandomAccessFile;
import org.codelibs.jcifs.smb.it.env.TcpRelay;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A connection that ends in the middle of a signed reply.
 *
 * <p>
 * A signature does not settle this on its own: what did not arrive is left as the receive buffer was, filled with
 * zeros, so for a file of zeros the reply verifies although most of it never came. Only the count of bytes received
 * tells the two apart.
 * </p>
 */
class SignedCutOffReplyIT extends AbstractSmbIT {

    private static final int FILE_BYTES = 60_000;

    /** Past every header, so the client is in the middle of the file's content. */
    private static final int LEAD_BYTES = 1_000;

    @Test
    @DisplayName("a read of zeros that is cut off fails")
    void cutOffReadOfZerosFails() throws Exception {
        final Properties props = new Properties();
        props.setProperty("jcifs.client.responseTimeout", "10000");
        final CIFSContext context = server().context(props);
        final String name = "cut-" + UUID.randomUUID() + ".bin";

        // closing the file of a connection that has gone may fail, which must not hide that the read was never tried
        boolean tried = false;
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        try (TcpRelay relay = TcpRelay.to(server().host(), server().port())) {
            final String url = "smb://" + relay.host() + ":" + relay.port() + "/" + server().share() + "/" + name;
            try (SmbRandomAccessFile file = new SmbRandomAccessFile(new SmbFile(url, context), "rw")) {
                file.write(new byte[FILE_BYTES]);
                file.seek(0);
                relay.holdRepliesAfter(LEAD_BYTES);
                final Future<Integer> reading = executor.submit(() -> file.read(new byte[FILE_BYTES]));
                // a receive thread elsewhere in this JVM could satisfy the wait below on its own
                final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (!relay.isHoldingReplies() && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                assertTrue(relay.isHoldingReplies(), "no reply to the read was split");
                awaitReplyBeingRead();
                relay.dropConnections();
                relay.releaseReplies();
                assertThrows(ExecutionException.class, () -> reading.get(20, TimeUnit.SECONDS), "the read reported success");
                tried = true;
            } catch (final IOException e) {
                if (!tried) {
                    throw e;
                }
            }
        } finally {
            executor.shutdownNow();
            try (SmbFile file = new SmbFile(server().url(server().share(), name), context)) {
                if (file.exists()) {
                    file.delete();
                }
            }
        }
    }
}
