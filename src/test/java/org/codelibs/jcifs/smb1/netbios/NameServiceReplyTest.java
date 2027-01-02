/* org.codelibs.jcifs.smb smb client library in Java
 * Copyright (C) 2000  "Michael B. Allen" <jcifs at samba dot org>
 *                     "Christopher R. Hertel" <jcifs at samba dot org>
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

package org.codelibs.jcifs.smb1.netbios;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;

import org.codelibs.jcifs.smb.netbios.FakeNameServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.MockedConstruction;

@DisplayName("Legacy name service replies that carry no answer")
class NameServiceReplyTest {

    private final FakeNameServer server = new FakeNameServer();

    @Test
    @DisplayName("an error reply that carries data ends the lookup, and later ones are still answered")
    void errorReplyWithData() throws Exception {
        final NameServiceClient client = new NameServiceClient();
        final InetAddress asked = InetAddress.getByName("192.0.2.1");

        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
            try (MockedConstruction<DatagramSocket> sockets = server.sockets()) {
                server.answer(FakeNameServer.serverFailure());
                assertThrows(UnknownHostException.class, () -> client.getByName(new Name("FIRST", 0x20, null), asked));

                server.answer(FakeNameServer.address());
                assertEquals("192.0.2.7", client.getByName(new Name("SECOND", 0x20, null), asked).getHostAddress());
            }
        });
    }

    @Test
    @DisplayName("a wait acknowledgement is not taken for the answer")
    void waitAcknowledgement() throws Exception {
        final NameServiceClient client = new NameServiceClient();
        final InetAddress asked = InetAddress.getByName("192.0.2.1");

        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
            try (MockedConstruction<DatagramSocket> sockets = server.sockets()) {
                server.answer(FakeNameServer.waitAcknowledgement(), FakeNameServer.address());

                assertEquals("192.0.2.7", client.getByName(new Name("FIRST", 0x20, null), asked).getHostAddress());
            }
        });
    }
}
